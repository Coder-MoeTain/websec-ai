from copy import deepcopy

from scripts.soak_v123 import summary_for


def _record():
    events = [
        {"event": "starting", "utc": "start", "elapsed_seconds": 0, "target_seconds": 86400,
         "interval_seconds": 300, "services": ["console", "one", "two"], "release_profile": True,
         "event_log": "fixture/events.jsonl"},
        {"event": "running", "utc": "running", "elapsed_seconds": 0, "database_bytes": 100},
    ]
    for i in range(288):
        events.append({
            "event": "wave", "utc": "wave", "elapsed_seconds": i * 300 + 5, "samples": [],
            "job_ids": [str(i)], "mixed": i == 0,
            "counts": {"succeeded": 1, "failed": 0, "cancelled": int(i == 0),
                       "recovered": int(i == 0), "duplicates": 1},
            "database_bytes": 105, "wal_bytes": 10, "queue_seconds": [0.2], "processing_seconds": [0.3],
        })
        if i in (0, 12):
            events.append({"event": "worker_restarted", "utc": "restart", "elapsed_seconds": i * 300 + 6,
                           "worker": ["one", "two"][int(i == 12)]})
    events.append({
        "event": "passed", "utc": "end", "elapsed_seconds": 86401, "published": 288,
        "integrity": {"integrity": "ok", "journal_mode": "wal", "foreign_key_violations": 0},
    })
    return events


def test_current_progress_is_not_an_acceptance_result():
    events = _record()
    assert summary_for(events[:-1])["status"] == "IMPLEMENTED BUT NOT VERIFIED"
    events[-1].update(event="failed", detail="fixture failure")
    report = summary_for(events)
    assert report["status"] == "FAILED"
    assert report["failure"] == "fixture failure"


def test_success_requires_duration_durability_and_mixed_work():
    events = _record()
    final = summary_for(events)
    assert final["status"] == "VERIFIED"
    assert final["database_growth_bytes"] == 5
    assert final["processing_seconds"] == {"count": 288, "mean": 0.3, "max": 0.3}
    for patch in ({"published": 287}, {"elapsed_seconds": 86399}, {"integrity": None}):
        changed = deepcopy(events)
        changed[-1].update(**patch)
        assert summary_for(changed)["status"] != "VERIFIED"
    for patch in ({"mixed": False}, {"job_ids": ["1"]}):
        changed = deepcopy(events)
        changed[2].update(**patch)
        assert summary_for(changed)["status"] != "VERIFIED"
