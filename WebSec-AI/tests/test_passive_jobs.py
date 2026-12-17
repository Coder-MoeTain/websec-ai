"""Exercise the local assessment queue with pure processors and a manual clock."""

from __future__ import annotations

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone
from threading import Barrier, Event

import pytest

from src.pilot.passive_jobs import Store


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class WorkerExit(BaseException):
    """Simulate a worker disappearing without publishing."""


def _exit(_input: dict) -> dict:
    raise WorkerExit


def test_restart_persists_inputs_until_processed_and_exposes_only_results(tmp_path):
    path = tmp_path / "nested" / "queue.sqlite3"
    clock = Clock()
    payload = {"routes": [{"method": "GET", "path": "/catalog"}], "traffic": [], "alerts": []}
    expected = {"route_count": 1}
    first = Store(path, clock=clock)
    submitted = first.submit(payload, "analyst")
    job_id = submitted["job_id"]
    assert submitted["status"] == "queued"
    assert submitted["attempts"] == 0
    assert "payload" not in submitted and "result" not in submitted
    assert first.health() == {"schema_version": 2, "worker_heartbeat_at": None}

    second = Store(path, clock=clock)
    assert second.list() == [submitted]
    assert second.get(job_id) == {**submitted, "result": None}

    def process(received: dict) -> dict:
        assert received == payload
        assert second.get(job_id)["status"] == "running"
        assert second.get(job_id)["result"] is None
        clock.advance(0.5)
        return expected

    assert second.work_once(process)
    third = Store(path, clock=clock)
    job = third.get(job_id)
    assert third.list() == [{key: value for key, value in job.items() if key != "result"}]
    assert job["status"] == "succeeded"
    assert job["result"] == expected
    assert job["attempts"] == 1
    assert "/catalog" not in json.dumps([job, third.list(), third.audit(), third.health()])
    assert datetime.fromisoformat(job["finished_at"]) == datetime.fromtimestamp(clock(), timezone.utc)
    assert third.health()["worker_heartbeat_at"] == job["finished_at"]
    with closing(sqlite3.connect(path)) as con:
        assert con.execute("PRAGMA user_version").fetchone() == (2,)
        assert con.execute("SELECT payload_json FROM jobs").fetchone() == (None,)

    clock.advance(2)
    assert third.work_once(lambda _: pytest.fail("nothing is queued")) is False
    assert datetime.fromisoformat(Store(path).health()["worker_heartbeat_at"]) == datetime.fromtimestamp(
        clock(), timezone.utc
    )


def test_expired_claim_requeues_then_fails_at_persisted_attempt_limit(tmp_path):
    path = tmp_path / "jobs.db"
    clock = Clock()
    first = Store(path, clock=clock, lease_seconds=10, max_attempts=2)
    job_id = first.submit({}, "analyst")["job_id"]
    with pytest.raises(WorkerExit):
        first.work_once(_exit)

    restarted = Store(path, clock=clock, lease_seconds=10, max_attempts=8)
    clock.advance(9.9)
    assert not restarted.work_once(lambda _: pytest.fail("live claim cannot be retried"))
    assert restarted.get(job_id)["attempts"] == 1
    clock.advance(0.1)
    with pytest.raises(WorkerExit):
        restarted.work_once(_exit)

    clock.advance(10)
    assert not restarted.work_once(lambda _: pytest.fail("job is out of retries"))
    job = restarted.get(job_id)
    assert (job["status"], job["attempts"], job["max_attempts"]) == ("failed", 2, 2)
    assert job["error"] == "lease_expired"
    assert job["result"] is None
    assert [
        (event["event"], event["from_status"], event["to_status"], event["details"])
        for event in reversed(restarted.audit(job_id))
    ] == [
        ("submitted", None, "queued", {"attempt": 0, "reason": None}),
        ("claimed", "queued", "running", {"attempt": 1, "reason": None}),
        ("requeued", "running", "queued", {"attempt": 1, "reason": "lease_expired"}),
        ("claimed", "queued", "running", {"attempt": 2, "reason": None}),
        ("failed", "running", "failed", {"attempt": 2, "reason": "lease_expired"}),
    ]


def test_expired_owner_cannot_publish_even_before_anyone_recovers(tmp_path):
    clock = Clock()
    store = Store(tmp_path / "jobs.db", clock=clock, lease_seconds=10)
    job_id = store.submit({}, "analyst")["job_id"]

    def too_late(_input: dict) -> dict:
        clock.advance(10)
        return {"source": "expired"}

    assert store.work_once(too_late)
    assert store.get(job_id)["status"] == "running"
    assert store.get(job_id)["result"] is None
    assert store.work_once(lambda _: {"source": "retried"})
    assert store.get(job_id)["result"] == {"source": "retried"}


def test_stale_worker_cannot_publish_while_replacement_owns_active_lease(tmp_path):
    path = tmp_path / "jobs.db"
    clock = Clock()
    first = Store(path, clock=clock, lease_seconds=10)
    second = Store(path, clock=clock, lease_seconds=10)
    job_id = first.submit({"routes": []}, "analyst")["job_id"]
    first_started, second_started = Event(), Event()
    release_first, release_second = Event(), Event()

    def delayed(started: Event, release: Event, label: str):
        def process(received: dict) -> dict:
            assert received == {"routes": []}
            started.set()
            assert release.wait(10)
            return {"worker": label}

        return process

    with ThreadPoolExecutor(max_workers=2) as pool:
        try:
            stale = pool.submit(first.work_once, delayed(first_started, release_first, "old"))
            assert first_started.wait(10)
            clock.advance(10)
            replacement = pool.submit(second.work_once, delayed(second_started, release_second, "new"))
            assert second_started.wait(10)
            release_first.set()
            assert stale.result(timeout=10)
            job = first.get(job_id)
            assert (job["status"], job["attempts"], job["result"]) == ("running", 2, None)
            release_second.set()
            assert replacement.result(timeout=10)
        finally:
            release_first.set()
            release_second.set()

    assert first.get(job_id)["result"] == {"worker": "new"}
    assert [event["event"] for event in first.audit(job_id)] == [
        "succeeded", "claimed", "requeued", "claimed", "submitted"
    ]


def test_concurrent_workers_claim_one_job_only(tmp_path):
    path = tmp_path / "jobs.db"
    first, second = Store(path), Store(path)
    job_id = first.submit({}, "analyst")["job_id"]
    start = Barrier(2, timeout=10)

    def poll(store: Store) -> bool:
        start.wait()
        return store.work_once(lambda _: {"ok": True})

    with ThreadPoolExecutor(max_workers=2) as pool:
        a = pool.submit(poll, first)
        b = pool.submit(poll, second)
        assert sorted((a.result(timeout=10), b.result(timeout=10))) == [False, True]

    assert first.get(job_id)["attempts"] == 1
    assert [event["event"] for event in first.audit(job_id)] == ["succeeded", "claimed", "submitted"]


def test_cancel_is_state_aware_and_discards_in_flight_result(tmp_path):
    path = tmp_path / "jobs.db"
    store = Store(path)
    cancel_client = Store(path)
    assert store.get("missing") is None
    assert store.cancel("missing", "operator") is None
    assert store.audit("missing") == []

    queued_id = store.submit({}, "analyst")["job_id"]
    cancelled = cancel_client.cancel(queued_id, "operator")
    assert (cancelled["status"], cancelled["attempts"]) == ("cancelled", 0)
    assert store.cancel(queued_id, "someone else") == cancelled
    assert not store.work_once(lambda _: pytest.fail("cancelled queuing cannot be claimed"))
    assert [event["event"] for event in store.audit(queued_id)] == ["cancelled", "submitted"]

    running_id = store.submit({}, "analyst")["job_id"]
    started, release = Event(), Event()

    def process(_input: dict) -> dict:
        started.set()
        assert release.wait(10)
        return {"discard": True}

    with ThreadPoolExecutor(max_workers=1) as pool:
        attempted = pool.submit(store.work_once, process)
        try:
            assert started.wait(10)
            assert cancel_client.cancel(running_id, "operator")["status"] == "cancelled"
        finally:
            release.set()
        assert attempted.result(timeout=10)

    assert store.get(running_id)["result"] is None
    events = store.audit(running_id)
    assert [(e["event"], e["actor"]) for e in events] == [
        ("cancelled", "operator"), ("claimed", "worker"), ("submitted", "analyst")
    ]
    assert events[0]["from_status"] == "running"

    finished_id = store.submit({}, "analyst")["job_id"]
    assert store.work_once(lambda _: {"keep": True})
    assert cancel_client.cancel(finished_id, "operator")["status"] == "succeeded"
    assert store.get(finished_id)["result"] == {"keep": True}
    assert [e["event"] for e in store.audit(finished_id)] == ["succeeded", "claimed", "submitted"]


def test_processor_failure_is_terminal_and_does_not_expose_input_or_exception(tmp_path, caplog, capsys):
    store = Store(tmp_path / "jobs.db")
    payload = {"routes": [{"path": "/internal-sentinel"}]}

    def process(_input: dict) -> dict:
        raise RuntimeError("private exception sentinel")

    job_id = store.submit(payload, "analyst")["job_id"]
    assert store.work_once(process)
    assert not store.work_once(lambda _: pytest.fail("processing failures are terminal"))
    assert store.cancel(job_id, "operator")["status"] == "failed"
    job = store.get(job_id)
    assert (job["status"], job["error"], job["attempts"], job["result"]) == ("failed", "processing_failed", 1, None)
    captured = capsys.readouterr()
    visible = json.dumps([job, store.audit(job_id), store.list(), store.health()]) + caplog.text + "".join(captured)
    assert "/internal-sentinel" not in visible
    assert "private exception sentinel" not in visible
    assert store.audit(job_id)[0]["details"] == {"attempt": 1, "reason": "processing_failed"}


@pytest.mark.parametrize("output", [[], {"count": float("nan")}, {"count": object()}])
def test_invalid_result_is_not_published(tmp_path, output):
    store = Store(tmp_path / "jobs.db")
    job_id = store.submit({}, "analyst")["job_id"]
    assert store.work_once(lambda _: output)
    job = store.get(job_id)
    assert (job["status"], job["error"], job["result"]) == ("failed", "invalid_result", None)


def test_payload_and_actor_validation_do_not_create_jobs(tmp_path):
    store = Store(tmp_path / "jobs.db")
    with pytest.raises(ValueError, match="JSON object"):
        store.submit({"value": object()}, "analyst")
    with pytest.raises(ValueError, match="encoded bytes"):
        store.submit({"value": "a" * (4 * 1024 * 1024)}, "analyst")
    with pytest.raises(ValueError, match="actor"):
        store.submit({}, "analyst\noperator")
    assert store.list() == []
    assert store.audit() == []


def test_result_and_audit_event_roll_back_together_on_storage_failure(tmp_path):
    path = tmp_path / "jobs.db"
    clock = Clock()
    store = Store(path, clock=clock, lease_seconds=10)
    job_id = store.submit({}, "analyst")["job_id"]
    with closing(sqlite3.connect(path)) as con, con:
        con.execute(
            """
            CREATE TRIGGER reject_success BEFORE INSERT ON audit_events WHEN NEW.event = 'succeeded'
            BEGIN SELECT RAISE(ABORT, 'test publish failure'); END
            """
        )
    with pytest.raises(sqlite3.IntegrityError, match="test publish failure"):
        store.work_once(lambda _: {"not_committed": True})
    assert store.get(job_id)["status"] == "running"
    assert store.get(job_id)["result"] is None
    assert [event["event"] for event in store.audit(job_id)] == ["claimed", "submitted"]

    with closing(sqlite3.connect(path)) as con, con:
        con.execute("DROP TRIGGER reject_success")
    clock.advance(10)
    assert store.work_once(lambda _: {"committed": True})
    assert store.get(job_id)["result"] == {"committed": True}


def test_lists_and_audit_are_bounded_and_fifo_claims_ignore_list_order(tmp_path):
    store = Store(tmp_path / "jobs.db", clock=Clock())
    ids = [store.submit({"sequence": i}, "analyst")["job_id"] for i in range(203)]
    assert [job["job_id"] for job in store.list()] == ids[::-1][:100]
    assert [event["job_id"] for event in store.audit()] == ids[::-1][:200]
    assert store.audit(ids[0])[0]["event"] == "submitted"
    assert store.work_once(lambda payload: {"sequence": payload["sequence"]})
    assert store.get(ids[0])["result"] == {"sequence": 0}
    assert store.get(ids[1])["status"] == "queued"


def test_refuses_a_newer_schema_without_modifying_it(tmp_path):
    path = tmp_path / "jobs.db"
    with closing(sqlite3.connect(path)) as con, con:
        con.execute("PRAGMA user_version = 99")
    with pytest.raises(RuntimeError, match="schema version: 99"):
        Store(path)
    with closing(sqlite3.connect(path)) as con:
        assert con.execute("PRAGMA user_version").fetchone() == (99,)
        assert con.execute("SELECT name FROM sqlite_master").fetchall() == []
