"""V12.3 release soak: isolated Docker, mixed offline evidence, and fault drills."""

import argparse
import hashlib
import json
import os
import secrets
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean

from scripts.soak_v122 import CONSOLE, SUBMIT
from scripts.soak_v123_workload import EXPECTED
from scripts.summarize_soak_v122 import memory_mib

MIXED = """
import json, sys
from src.pilot.passive_cli import store
body = json.load(sys.stdin)
queue = store()
first = queue.submit(body, 'rc-fixture', idempotency_key=sys.argv[1])
second = queue.submit(body, 'rc-fixture', idempotency_key=sys.argv[1])
assert first['job_id'] == second['job_id']
print(json.dumps(first['job_id']))
"""

FAULT = """
import json, os, sys
from src.pilot.passive_cli import store
queue = store()
mode = sys.argv[1]
job = queue.submit({}, 'rc-fault')
def callback(payload):
    if mode == 'abandoned':
        print(json.dumps(job['job_id']), flush=True)
        os._exit(73)
    if mode == 'cancelled':
        assert queue.cancel(job['job_id'], 'rc-fault')['status'] == 'cancelled'
        return {'must_not_publish': True}
    raise ValueError('controlled RC processor failure')
assert queue.work_once(callback)
print(json.dumps(job['job_id']))
"""

VERIFY = CONSOLE + """
import hashlib
from urllib.error import HTTPError
from html import unescape
from src.pilot.passive_cli import store
from src.web.redact import redact_absolute_paths
ids = json.load(sys.stdin)
queue = store()
report_hashes = {}
for job_id, spec in ids.items():
    job = queue.get(job_id)
    assert job['status'] == spec['state'], (job_id, job['status'])
    if job['status'] == 'succeeded':
        path = '/api/passive/jobs/' + job_id + '/report'
        report = request(path)
        data = report['result']
        assert report == redact_absolute_paths(job)
        assert data['tested_endpoints'] is None
        assert all(not finding['confirmed'] and finding['status'] == 'needs_validation'
                   for finding in data['findings'])
        for field, count in spec.get('counts', {}).items():
            assert len(data[field]) == count, (field, len(data[field]))
        if spec.get('model'):
            assert all(p['classification_threshold'] == 0.45 for p in data['predictions'])
            for fmt in ('html', 'md'):
                req = Request('http://127.0.0.1:8765' + path + '?fmt=' + fmt,
                              headers={'Authorization': 'Bearer ' + os.environ['WEBSEC_API_TOKEN']})
                with client.open(req, timeout=10) as response:
                    text = response.read().decode()
                rendered = (unescape(text.partition('<pre>')[2].rpartition('</pre>')[0])
                            if fmt == 'html' else '\\n'.join(line[4:] for line in text.splitlines()[2:]))
                assert json.loads(rendered) == report, f'{fmt} public report differed from JSON'
        encoded = json.dumps(job['result'], sort_keys=True).encode()
        assert b'must-be-redacted' not in encoded
        report_hashes[job_id] = hashlib.sha256(encoded).hexdigest()
        if spec.get('recovered'):
            assert job['attempts'] == 2
            assert any(row['details']['reason'] == 'lease_expired' for row in queue.audit(job_id))
    else:
        assert job['result'] is None
        try:
            request('/api/passive/jobs/' + job_id + '/report')
        except HTTPError as exc:
            assert exc.code == 409
        else:
            raise RuntimeError('A terminal non-success job returned a report')
        if job['status'] == 'failed':
            assert job['error'] == 'processing_failed'
print(json.dumps(report_hashes))
"""

MEMORY_PEAK = """
import json
from pathlib import Path
peak = Path('/sys/fs/cgroup/memory.peak')
print(json.dumps(int(peak.read_text().strip()) if peak.is_file() else None))
"""

DB_CHECK = """
import hashlib, json, sqlite3, sys
from contextlib import closing
from src.pilot.passive_cli import database_path
db = database_path()
ids = json.load(sys.stdin)
def size(path):
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return 0
with closing(sqlite3.connect(db)) as con:
    if ids:
        rows = con.execute(
            'SELECT job_id,status,created_at,started_at,finished_at FROM jobs WHERE job_id IN ('
            + ','.join('?' for _ in ids) + ')', ids).fetchall()
        print(json.dumps({
            'states': {r[0]:r[1] for r in rows},
            'queue_seconds': [r[3]-r[2] for r in rows if r[3] is not None],
            'processing_seconds': [r[4]-r[3] for r in rows if r[4] is not None and r[3] is not None],
            'database_bytes': db.stat().st_size,
            'wal_bytes': size(db.with_name(db.name+'-wal')),
            'shm_bytes': size(db.with_name(db.name+'-shm')),
        }))
    else:
        assert con.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
        assert con.execute('PRAGMA foreign_key_check').fetchall() == []
        assert con.execute('PRAGMA journal_mode').fetchone()[0] == 'wal'
        report_hashes = {job: hashlib.sha256(json.dumps(json.loads(result), sort_keys=True).encode()).hexdigest()
                         for job, result in con.execute('SELECT job_id,result_json FROM jobs WHERE result_json IS NOT NULL')}
        publications = dict(con.execute("SELECT job_id,count(*) FROM audit_events WHERE event='succeeded' GROUP BY job_id"))
        assert set(publications) == set(report_hashes) and set(publications.values()) == {1}
        print(json.dumps({'integrity': 'ok', 'foreign_key_violations': 0, 'journal_mode': 'wal',
            'counts': dict(con.execute('SELECT status,count(*) FROM jobs GROUP BY status')),
            'published': report_hashes}))
"""


def describe_duration(samples):
    return {"count": len(samples), "mean": round(mean(samples), 3) if samples else None,
            "max": round(max(samples), 3) if samples else None}


def meets_release_gate(events, waves):
    start, terminal = events[0], events[-1]
    if not (terminal["event"] == "passed" and start["release_profile"]
            and terminal["elapsed_seconds"] >= 86400 and waves):
        return False
    expected_workers = set(start["services"][1:])
    workers = {event["worker"] for event in events if event["event"] == "worker_restarted"}
    report_count = sum(wave["counts"]["succeeded"] for wave in waves)
    jobs = [job for wave in waves for job in wave["job_ids"]]
    samples = [0, *(wave["elapsed_seconds"] for wave in waves), terminal["elapsed_seconds"]]
    return (
        workers == expected_workers
        and all(0 <= b - a <= start["interval_seconds"] + 60 for a, b in zip(samples, samples[1:]))
        and any(wave["mixed"] for wave in waves)
        and any(wave["counts"].get("recovered") for wave in waves)
        and any(wave["counts"].get("cancelled") for wave in waves)
        and len(jobs) == len(set(jobs))
        and report_count == terminal["published"]
        and terminal.get("integrity") == {"integrity": "ok", "journal_mode": "wal", "foreign_key_violations": 0}
    )


def summary_for(events):
    start = events[0]
    waves = [event for event in events if event["event"] == "wave"]
    terminal = events[-1]
    accepted = meets_release_gate(events, waves)
    samples = {}
    for event in waves:
        for sample in event["samples"]:
            previous = samples.setdefault(sample["Name"], {"cpu_percent": 0.0, "memory_mib": 0.0,
                                                            "cgroup_peak_mib": None})
            previous["cpu_percent"] = max(previous["cpu_percent"], float(sample["CPUPerc"].rstrip("%")))
            previous["memory_mib"] = max(previous["memory_mib"], memory_mib(sample["MemUsage"]))
            if sample.get("cgroup_peak_bytes") is not None:
                previous["cgroup_peak_mib"] = max(previous["cgroup_peak_mib"] or 0,
                                                 sample["cgroup_peak_bytes"] / 2**20)
    counts = {key: sum(wave["counts"].get(key, 0) for wave in waves)
              for key in ("succeeded", "failed", "cancelled", "recovered", "duplicates")}
    return {
        "status": "VERIFIED" if accepted else "FAILED" if terminal["event"] == "failed"
        else "IMPLEMENTED BUT NOT VERIFIED",
        "last_event": terminal["event"], "started_at": next(
            (event["utc"] for event in events if event["event"] == "running"), None),
        "ended_at": terminal["utc"] if terminal["event"] in {"passed", "failed"} else None,
        "elapsed_seconds": terminal["elapsed_seconds"], "target_seconds": start["target_seconds"],
        "jobs_submitted": sum(counts[key] for key in ("succeeded", "failed", "cancelled")),
        "job_counts": counts, "expected_failed_jobs": counts["failed"],
        "waves": len(waves), "mixed_waves": sum(bool(wave.get("mixed")) for wave in waves),
        "worker_restarts": sum(event["event"] == "worker_restarted" for event in events),
        "queue_seconds": describe_duration([v for wave in waves for v in wave["queue_seconds"]]),
        "processing_seconds": describe_duration([v for wave in waves for v in wave["processing_seconds"]]),
        "sample_maxima": samples,
        "last_database_bytes": waves[-1]["database_bytes"] if waves else None,
        "peak_sampled_wal_bytes": max((wave["wal_bytes"] for wave in waves), default=None),
        "initial_database_bytes": next((event["database_bytes"] for event in events if event["event"] == "running"), None),
        "database_growth_bytes": (
            waves[-1]["database_bytes"] - next(event["database_bytes"] for event in events if event["event"] == "running")
            if waves else None
        ),
        "database_integrity": terminal.get("integrity"), "failure": terminal.get("detail"),
        "metrics_scope": "Docker CPU/memory samples; cgroup high-water memory when available; SQLite job timing.",
        "job_count_scope": "Verified waves; an unfinished wave may have additional submitted jobs.",
        "event_log": start["event_log"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--image", default="websec-v122-soak:local")
    parser.add_argument("--console-image", default="websec-v122-console:local")
    parser.add_argument("--duration", type=int, default=86400)
    parser.add_argument("--interval", type=int, default=300)
    parser.add_argument("--restart-every", type=int, default=3600)
    parser.add_argument("--mixed-every", type=int, default=12)
    args = parser.parse_args()
    if not (1 <= args.duration and 5 <= args.interval <= 300 and 5 <= args.restart_every <= 3600
            and 1 <= args.mixed_every <= 12):
        parser.error("Use positive duration, a 5–300 s sampling interval and bounded workloads/restarts.")
    if args.summary and args.summary.exists():
        parser.error("Choose a new summary path; earlier evidence will not be overwritten.")
    args.output.mkdir(parents=True, exist_ok=False)
    path = args.output / "events.jsonl"
    summary = args.summary or args.output / "summary.json"
    summary.parent.mkdir(parents=True, exist_ok=True)
    label = "websec-v123-" + secrets.token_hex(5)
    console, *workers = services = [f"{label}-console", f"{label}-1", f"{label}-2"]
    volume = f"{label}-state"
    token = secrets.token_urlsafe(32)
    env = {**os.environ, "WEBSEC_API_TOKEN": token}
    events = []
    started = time.monotonic()

    def event(kind, **fields):
        row = {"event": kind, "utc": datetime.now(timezone.utc).isoformat(),
               "elapsed_seconds": round(time.monotonic() - started, 3), **fields}
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row) + "\n")
        events.append(row)
        temp = summary.with_name(summary.name + f".{label}.tmp")
        temp.write_text(json.dumps(summary_for(events), indent=2) + "\n", encoding="utf-8")
        temp.replace(summary)

    def docker(*argv, data=None, expected=0, timeout=60):
        proc = subprocess.run(["docker", *argv], input=data, capture_output=True, text=True, env=env,
                              encoding="utf-8", errors="replace", timeout=timeout)
        if expected is not None and proc.returncode != expected:
            raise RuntimeError(f"docker {argv[0]} returned {proc.returncode}: "
                               + proc.stderr.replace(token, "[redacted]")[:500])
        return proc.stdout.strip()

    def execute(program, *argv, data=None, expected=0):
        return json.loads(docker("exec", "-i", console, "python", "-c", program, *argv,
                                 data=json.dumps(data), expected=expected))

    def peak_memory(name):
        return json.loads(docker("exec", name, "python", "-c", MEMORY_PEAK))

    expected_hashes = {}
    expected_counts = {}
    next_restart = 0
    wave = 0
    try:
        event("starting", target_seconds=args.duration, interval_seconds=args.interval,
              release_profile=args.duration >= 86400, event_log=str(path), services=services, volume=volume)
        image_ids = {image: docker("image", "inspect", "--format", "{{.Id}}", image)
                     for image in (args.image, args.console_image)}
        docker("volume", "create", volume)
        for name in services:
            options = ("--env", "WEBSEC_API_TOKEN", "--env", "WEBSEC_API_ROLE=admin") if name == console else (
                "--read-only", "--env", "WEBSEC_PASSIVE_LEASE_SECONDS=12")
            docker("run", "--pull", "never", "--detach", "--name", name, "--init", "--network", "none",
                   "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--log-opt", "max-size=5m",
                   "--memory", "2g" if name == console else "256m", *options,
                   "--mount", f"type=volume,source={volume},target=/var/lib/websec",
                   args.console_image if name == console else args.image)
            if docker("inspect", "-f", "{{.HostConfig.NetworkMode}}", name) != "none" or docker("port", name):
                raise RuntimeError("The RC containers are not isolated")
        ready = time.monotonic() + 60
        while docker("exec", console, "python", "-c",
                     CONSOLE + "assert request('/health/passive')['ready']; print('ready')", expected=None) != "ready":
            if time.monotonic() > ready:
                raise RuntimeError("The isolated console and workers did not become ready")
            time.sleep(0.5)
        started = time.monotonic()
        initial_db = int(docker("exec", console, "python", "-c",
                                "from src.pilot.passive_cli import database_path; print(database_path().stat().st_size)"))
        deadline = started + args.duration
        event("running", image_ids=image_ids, database_bytes=initial_db,
              docker_engine=docker("version", "--format", "{{.Server.Version}}"))
        last_start = started
        while time.monotonic() < deadline:
            wave_start = time.monotonic()
            if wave_start - last_start > args.interval + 60:
                raise RuntimeError("A sampling interval was missed")
            last_start = wave_start
            ids = execute(SUBMIT, str(wave))
            spec = {job: {"state": "succeeded", "counts": {"traffic": 100}} for job in ids}
            number_duplicates = len(ids)
            mixed = None
            pre_restart_peak = {}
            if wave % args.mixed_every == 0:
                proc = subprocess.run(
                    [sys.executable, "-m", "scripts.soak_v123_workload"],
                    env={**os.environ, "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1",
                         "OMP_NUM_THREADS": "1", "MKL_NUM_THREADS": "1", "TOKENIZERS_PARALLELISM": "false"},
                    capture_output=True, encoding="utf-8", errors="replace", timeout=150,
                )
                (args.output / f"model-{wave:03}.stderr.log").write_text(proc.stderr, encoding="utf-8")
                if proc.returncode:
                    raise RuntimeError(f"Mixed workload preparation returned {proc.returncode}; see retained stderr")
                prepared = json.loads(proc.stdout)
                mixed = prepared["measurements"]
                assert prepared["temporary_files_cleaned"]
                job = execute(MIXED, f"rc-mixed-{wave}", data=prepared["payload"])
                spec[job] = {"state": "succeeded", "counts": EXPECTED, "model": True}
                number_duplicates += 1
            if wave == 0 or time.monotonic() >= next_restart:
                wait_for(execute, spec)
                paused = []
                try:
                    for worker in workers:
                        docker("pause", worker)
                        paused.append(worker)
                    for mode in ("cancelled", "failed", "abandoned"):
                        # The disposable callback creates the fault; production workers recover it.
                        program = "import os; os.environ['WEBSEC_PASSIVE_LEASE_SECONDS']='12'\n" + FAULT
                        job = execute(program, mode, expected=73 if mode == "abandoned" else 0)
                        spec[job] = {"state": "succeeded" if mode == "abandoned" else mode,
                                     "recovered": mode == "abandoned"}
                finally:
                    for worker in paused:
                        docker("unpause", worker)
                worker = workers[sum(e["event"] == "worker_restarted" for e in events) % len(workers)]
                pre_restart_peak[worker] = peak_memory(worker)
                docker("restart", "--timeout", "8", worker)
                event("worker_restarted", worker=worker)
                next_restart = time.monotonic() + args.restart_every
            stats = wait_for(execute, spec)
            hashes = execute(VERIFY, data=spec)
            if set(expected_hashes) & set(spec):
                raise RuntimeError("A later wave reused a prior job ID")
            expected_hashes.update(hashes)
            counts = {key: list(stats["states"].values()).count(key)
                      for key in ("succeeded", "failed", "cancelled")}
            for key, value in counts.items():
                if value:
                    expected_counts[key] = expected_counts.get(key, 0) + value
            counts.update(recovered=sum(bool(item.get("recovered")) for item in spec.values()),
                          duplicates=number_duplicates)
            samples = [json.loads(row) for row in docker("stats", "--no-stream", "--format", "{{json .}}",
                                                       *services).splitlines()]
            if sorted(sample["Name"] for sample in samples) != sorted(services):
                raise RuntimeError("A service did not return Docker resource samples")
            for name in services:
                state = json.loads(docker("inspect", "--format", "{{json .State}}", name))
                if not state["Running"] or state["OOMKilled"]:
                    raise RuntimeError(f"Unexpected container termination: {name}")
            for sample in samples:
                measured = [value for value in (peak_memory(sample["Name"]), pre_restart_peak.get(sample["Name"]))
                            if value is not None]
                sample["cgroup_peak_bytes"] = max(measured, default=None)
            event("wave", wave=wave, job_ids=list(spec), counts=counts, mixed=mixed, samples=samples, **stats)
            wave += 1
            time.sleep(max(0, min(deadline, wave_start + args.interval) - time.monotonic()))
        if time.monotonic() - last_start > args.interval + 60:
            raise RuntimeError("The final sampling gap was too long")
        final = execute(DB_CHECK, data=[])
        if final["published"] != expected_hashes or final["counts"] != expected_counts:
            raise RuntimeError("Final SQLite state did not match observed job/report history")
        if args.duration >= 86400 and {e["worker"] for e in events if e["event"] == "worker_restarted"} != set(workers):
            raise RuntimeError("Both workers must restart during the release soak")
        event("passed", integrity={key: final[key] for key in ("integrity", "journal_mode", "foreign_key_violations")},
              published=len(expected_hashes), report_index_sha256=hashlib.sha256(
                  json.dumps(expected_hashes, sort_keys=True).encode()).hexdigest())
    except (Exception, KeyboardInterrupt) as error:
        event("failed", detail=f"{type(error).__name__}: {error}"[:750])
        raise
    finally:
        for name in services:
            docker("rm", "-f", name, expected=None)
        docker("volume", "rm", volume, expected=None)


def wait_for(execute, spec):
    expiry = time.monotonic() + 65
    while True:
        stats = execute(DB_CHECK, data=list(spec))
        if stats["states"] == {job: item["state"] for job, item in spec.items()}:
            return stats
        if any(state not in {"queued", "running", spec[job]["state"]}
               for job, state in stats["states"].items()) or time.monotonic() > expiry:
            raise RuntimeError(f"Unexpected or timed-out job states: {stats['states']}")
        time.sleep(0.5)


if __name__ == "__main__":
    main()
