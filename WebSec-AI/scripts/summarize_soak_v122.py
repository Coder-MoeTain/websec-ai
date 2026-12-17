"""Summarize measured Docker soak evidence and enforce the 24-hour release gate."""

import argparse
import json
import math
import re
from pathlib import Path
from statistics import median

REQUIRED_SECONDS = 86_400
MAX_SAMPLE_INTERVAL_SECONDS = 300
MAX_RESTART_INTERVAL_SECONDS = 3600
MEMORY_UNITS = {"B": 1, "KiB": 2**10, "MiB": 2**20, "GiB": 2**30,
                "kB": 10**3, "MB": 10**6, "GB": 10**9}


def memory_mib(value):
    amount, unit = re.fullmatch(r"([\d.]+)\s*(\w+)", value.split("/", 1)[0].strip()).groups()
    return float(amount) * MEMORY_UNITS[unit] / 2**20


def summarize(events):
    if not events or events[0]["event"] != "starting":
        raise ValueError("The soak record has no startup event.")
    running = [event for event in events if event["event"] == "running"]
    waves = [event for event in events if event["event"] == "wave"]
    restarts = [event for event in events if event["event"] == "worker_restarted"]
    verdict = events[-1]
    samples = {}
    for wave in waves:
        for sample in wave["services"]:
            group = samples.setdefault(sample["Name"], {"cpu_percent": [], "memory_mib": []})
            group["cpu_percent"].append(float(sample["CPUPerc"].removesuffix("%")))
            group["memory_mib"].append(memory_mib(sample["MemUsage"]))

    elapsed = verdict["elapsed_seconds"]
    status = "IMPLEMENTED BUT NOT VERIFIED"
    reason = "The soak has no terminal verdict yet."
    exit_code = 2
    if verdict["event"] == "failed":
        status, reason, exit_code = "BLOCKED", "The soak recorded a failure.", 1
    elif verdict["event"] == "passed":
        start = events[0]
        interval = start["interval_seconds"]
        restart_interval = start["restart_seconds"]
        active_times = [0, *(event["elapsed_seconds"] for event in events[1:])]
        times = [0, *(wave["elapsed_seconds"] for wave in waves), elapsed]
        restart_times = [0, *(entry["elapsed_seconds"] for entry in restarts), elapsed]
        # A terminal event alone cannot establish the release gate: require
        # plausible sample cadence, real work, and agreement with DB counts.
        continuous = (
            5 <= interval <= MAX_SAMPLE_INTERVAL_SECONDS
            and all(0 <= b - a <= interval + 60 for a, b in zip(times, times[1:]))
            and all(0 <= a <= b for a, b in zip(active_times, active_times[1:]))
        )
        counts = verdict["counts"]
        jobs = [job for wave in waves for job in wave["jobs"]]
        expected_services = sorted(start["services"])
        workers = set(start["services"][1:])
        complete = (events[1]["event"] == "running" and len(running) == 1
                    and not any(event["event"] in {"passed", "failed", "starting"} for event in events[1:-1])
                    and len(expected_services) == len(set(expected_services)) == 3
                    and len(waves) == verdict["waves"] > 0
                    and len(jobs) == len(set(jobs)) == verdict["jobs"] == 4 * len(waves)
                    and counts == {"succeeded": len(jobs)} and len(restarts) == verdict["restarts"]
                    and all(wave["wave"] == i and len(wave["jobs"]) == 4 and wave["completed"] == 4 * (i + 1)
                            and sorted(sample["Name"] for sample in wave["services"]) == expected_services
                            for i, wave in enumerate(waves))
                    and all(math.isfinite(value) and value >= 0
                            for group in samples.values() for series in group.values() for value in series))
        restart_coverage = (
            5 <= restart_interval <= MAX_RESTART_INTERVAL_SECONDS
            and workers == {entry["worker"] for entry in restarts}
            and all(b - a <= restart_interval + interval + 60 for a, b in zip(restart_times, restart_times[1:]))
        )
        if (start["requested_seconds"] >= REQUIRED_SECONDS and math.isfinite(elapsed)
                and elapsed >= REQUIRED_SECONDS and continuous and complete and restart_coverage):
            status, reason, exit_code = "VERIFIED", "The 24-hour soak and durable job checks passed.", 0
        else:
            reason = "A completed run did not satisfy the 24-hour release criteria."
            exit_code = 1
    return {
        "status": status, "reason": reason, "last_event": verdict["event"],
        "last_recorded_elapsed_seconds": elapsed, "waves": len(waves),
        "completed_jobs": waves[-1]["completed"] if waves else 0,
        "worker_restarts": len(restarts),
        "database_bytes": waves[-1]["database_bytes"] if waves else None,
        "wal_bytes": waves[-1]["wal_bytes"] if waves else None,
        "median_wave_seconds": median(wave["wave_seconds"] for wave in waves) if waves else None,
        "sample_maxima": {name: {metric: round(max(values), 3) for metric, values in group.items()}
                          for name, group in samples.items()},
    }, exit_code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=Path, help="Path to the soak runner's events.jsonl")
    args = parser.parse_args()
    try:
        with args.events.open(encoding="utf-8") as handle:
            result, exit_code = summarize([json.loads(line) for line in handle if line.strip()])
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.exit(1, f"Could not validate soak evidence: {error}\n")
    print(json.dumps(result, indent=2))
    raise SystemExit(exit_code)


if __name__ == "__main__":
    main()
