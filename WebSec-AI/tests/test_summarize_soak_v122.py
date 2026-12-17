from scripts.summarize_soak_v122 import summarize


def _record(duration=86_400):
    services = ["console", "worker-a", "worker-b"]
    events = [
        {"event": "starting", "requested_seconds": duration, "interval_seconds": 300,
         "restart_seconds": 3600, "services": services},
        {"event": "running", "elapsed_seconds": 0.1},
    ]
    steps = list(range(3, duration, 300))
    for i, elapsed in enumerate(steps):
        events.append({"event": "wave", "wave": i, "elapsed_seconds": elapsed,
                       "jobs": [f"{i}-{j}" for j in range(4)], "completed": 4 * (i + 1),
                       "wave_seconds": 3.2, "database_bytes": 100 * (i + 1), "wal_bytes": 0,
                       "services": [{"Name": name, "CPUPerc": "0.12%", "MemUsage": "20MiB / 256MiB"}
                                    for name in services]})
        if i and i % 12 == 0:
            events.append({"event": "worker_restarted", "worker": services[1 + (i // 12) % 2],
                           "elapsed_seconds": elapsed + 1})
    events.append({"event": "passed", "elapsed_seconds": duration + 0.2, "waves": len(steps),
                   "restarts": sum(event["event"] == "worker_restarted" for event in events), "jobs": len(steps) * 4,
                   "counts": {"succeeded": len(steps) * 4}})
    return events


def test_summary_distinguishes_running_short_and_failed_soak():
    short = _record(30)
    assert summarize(short[:-1])[1] == 2
    result, exit_code = summarize(short)
    assert exit_code == 1 and result["status"] == "IMPLEMENTED BUT NOT VERIFIED"
    assert result["sample_maxima"]["console"] == {"cpu_percent": 0.12, "memory_mib": 20.0}
    short[-1]["event"] = "failed"
    assert summarize(short)[0]["status"] == "BLOCKED"


def test_24_hour_gate_checks_actual_cadence_restarts_and_durable_counts():
    events = _record()
    result, exit_code = summarize(events)
    assert exit_code == 0 and result["status"] == "VERIFIED"
    assert result["completed_jobs"] == 1152
    for field, value in (("elapsed_seconds", 200), ("counts", {"succeeded": 100}), ("restarts", 1)):
        altered = [*events[:-1], {**events[-1], field: value}]
        assert summarize(altered)[1] == 1
    wave = next(event for event in events if event["event"] == "wave" and event["wave"] == 100)
    wave["elapsed_seconds"] -= 130
    assert summarize(events)[1] == 1


def test_24_hour_gate_rejects_weakened_cadence_and_incomplete_metrics():
    for field in ("interval_seconds", "restart_seconds"):
        events = _record()
        events[0][field] = 86_400
        assert summarize(events)[1] == 1
    events = _record()
    events = [event for event in events if not (
        event["event"] == "worker_restarted" and 7100 < event["elapsed_seconds"] < 7300)]
    events[-1]["restarts"] -= 1
    assert summarize(events)[1] == 1
    events = _record()
    events[2]["services"][0]["CPUPerc"] = "nan%"
    assert summarize(events)[1] == 1
