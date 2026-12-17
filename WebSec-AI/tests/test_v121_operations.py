"""V12.1 acceptance tests against real local SQLite and disposable Python processes."""

import json
import signal
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from threading import Barrier

import pytest
from fastapi.testclient import TestClient

from src.pilot import passive_cli
from src.pilot.passive_backup import snapshot
from src.pilot.passive_jobs import IdempotencyConflict, QueueFull, Store, _MIGRATION_1
from src.web.app import create_app
from tests.conftest_auth import RESEARCHER_TOKEN, TOKEN_MAP_JSON, auth_header

PYTHON_PROCESS = getattr(sys, "_base_executable", sys.executable)


def test_migration_preserves_history_and_no_longer_exposes_token_fragments(tmp_path):
    path = tmp_path / "v12.db"
    with closing(sqlite3.connect(path)) as con, con:
        for ddl in _MIGRATION_1:
            con.execute(ddl)
        con.execute("PRAGMA user_version=1")
        con.execute(
            """INSERT INTO jobs(job_id, status, actor, attempts, max_attempts, created_at, updated_at, finished_at, result_json)
               VALUES ('original', 'succeeded', 'researcher:test…ec', 1, 3, 10, 11, 11, ?)""",
            (json.dumps({"evidence_refs": ["digest#1"]}),),
        )
        con.execute("""INSERT INTO audit_events(job_id, event, actor, at, to_status, attempt)
                       VALUES ('original', 'submitted', 'researcher:test…ec', 10, 'queued', 0)""")
    assert Store(path).get("original")["result"] == {"evidence_refs": ["digest#1"]}
    assert Store(path).audit("original")[0]["actor"] == "researcher:legacy-redacted"
    with closing(sqlite3.connect(path)) as con, con:
        assert con.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        for sql in ("UPDATE audit_events SET attempt=0", "DELETE FROM audit_events"):
            with pytest.raises(sqlite3.IntegrityError, match="append-only"):
                con.execute(sql)


def test_concurrent_migration_of_same_v1_database_is_applied_once(tmp_path):
    path = tmp_path / "concurrent-v1.sqlite3"
    with closing(sqlite3.connect(path)) as con, con:
        assert con.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        for ddl in _MIGRATION_1:
            con.execute(ddl)
        con.execute("PRAGMA user_version=1")
        con.execute(
            """INSERT INTO jobs(job_id, status, actor, max_attempts, created_at, updated_at, payload_json)
               VALUES ('legacy', 'queued', 'researcher:test…ec', 3, 10, 10, '{}')"""
        )
        con.execute(
            """INSERT INTO audit_events(job_id, event, actor, at, to_status, attempt)
               VALUES ('legacy', 'submitted', 'researcher:test…ec', 10, 'queued', 0)"""
        )

    start = Barrier(2, timeout=10)

    class ConcurrentOpener(Store):
        @contextmanager
        def _write(self):
            # Force both openers to observe v1 before either can migrate.
            start.wait()
            with super()._write() as con:
                yield con

    with ThreadPoolExecutor(max_workers=2) as pool:
        both = list(pool.map(ConcurrentOpener, (path, path)))
    for queue in [*both, Store(path)]:
        assert queue.health()["schema_version"] == 2
        assert queue.get("legacy")["actor"] == "researcher:legacy-redacted"
        assert [(row["event"], row["actor"]) for row in queue.audit("legacy")] == [
            ("submitted", "researcher:legacy-redacted"),
        ]
    with closing(sqlite3.connect(path)) as con:
        columns = [row[1] for row in con.execute("PRAGMA table_info(jobs)")]
        assert columns.count("submission_key") == columns.count("submission_digest") == 1
        assert con.execute("PRAGMA foreign_key_check").fetchall() == []


def test_idempotency_is_actor_scoped_atomic_and_state_independent(tmp_path):
    path = tmp_path / "queue.db"
    queue = Store(path, max_pending=2)
    with ThreadPoolExecutor(max_workers=8) as pool:
        replies = tuple(pool.map(
            lambda _: Store(path).submit({"value": 1}, "researcher:r1", idempotency_key="same-attempt"), range(12)
        ))
    assert len({reply["job_id"] for reply in replies}) == 1
    job = replies[0]["job_id"]
    assert len(queue.audit(job)) == 1
    with pytest.raises(IdempotencyConflict):
        queue.submit({"value": 2}, "researcher:r1", idempotency_key="same-attempt")
    assert queue.submit({"value": 1}, "researcher:r2", idempotency_key="same-attempt")["job_id"] != job
    with pytest.raises(QueueFull):
        queue.submit({"value": 3}, "researcher:r3")
    assert queue.work_once(lambda payload: payload)
    assert Store(path).submit({"value": 1}, "researcher:r1", idempotency_key="same-attempt")["status"] == "succeeded"


def _wait_for(check, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.02)
    pytest.fail("Timed out waiting for isolated worker state")


def test_actual_process_crash_and_restart_preserve_evidence_and_claim_history(tmp_path):
    path = tmp_path / "crash.db"
    store = Store(path, lease_seconds=1.5)
    evidence = {"evidence_refs": [{"input_sha256": "a" * 64, "index": 8}]}
    job = store.submit(evidence, "operator")["job_id"]
    program = """
import sys, time
from pathlib import Path
from src.pilot.passive_jobs import Store
Store(Path(sys.argv[1]), lease_seconds=1.5).work_once(lambda payload: time.sleep(60))
"""
    proc = subprocess.Popen([PYTHON_PROCESS, "-c", program, str(path)])
    try:
        _wait_for(lambda: store.get(job)["status"] == "running")
        proc.kill()
        assert proc.wait(timeout=10) != 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
    # Use a pure identity processor to verify byte-independent storage recovery.
    retry = """
import sys, time
from pathlib import Path
from src.pilot.passive_jobs import Store
store = Store(Path(sys.argv[1]), lease_seconds=1.5)
deadline = time.monotonic() + 8
while not store.work_once(lambda payload: payload):
    if time.monotonic() >= deadline:
        raise SystemExit(2)
    time.sleep(0.05)
"""
    subprocess.run([PYTHON_PROCESS, "-c", retry, str(path)], check=True, timeout=15)
    assert Store(path).get(job)["result"] == evidence
    assert [row["event"] for row in store.audit(job)] == ["succeeded", "claimed", "requeued", "claimed", "submitted"]


def test_two_processes_can_drain_distinct_fifo_claims(tmp_path):
    path = tmp_path / "concurrent.db"
    db = Store(path)
    ids = [db.submit({"ordinal": index}, "operator")["job_id"] for index in range(24)]
    program = """
import os, sys, time
from pathlib import Path
from src.pilot.passive_jobs import Store
def process(payload):
    time.sleep(0.10)
    return {**payload, 'pid': os.getpid()}
while Store(Path(sys.argv[1])).work_once(process):
    pass
"""
    one = subprocess.Popen([PYTHON_PROCESS, "-c", program, str(path)])
    two = subprocess.Popen([PYTHON_PROCESS, "-c", program, str(path)])
    try:
        assert one.wait(timeout=15) == two.wait(timeout=15) == 0
    finally:
        for proc in (one, two):
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
    jobs = [db.get(job) for job in ids]
    assert [job["result"]["ordinal"] for job in jobs] == list(range(24))
    assert len({job["result"]["pid"] for job in jobs}) == 2
    assert all(job["attempts"] == 1 for job in jobs)


def test_storage_full_rolls_back_publish_and_worker_recovers_after_capacity_returns(tmp_path):
    class ConstrainedStore(Store):
        constrained = False

        @contextmanager
        def _connect(self):
            with super()._connect() as con:
                if self.constrained:
                    pages = con.execute("PRAGMA page_count").fetchone()[0]
                    con.execute(f"PRAGMA max_page_count={pages}")
                yield con

    now = [100.0]
    path = tmp_path / "capacity.db"
    db = ConstrainedStore(path, clock=lambda: now[0], lease_seconds=1)
    ref = db.submit({"evidence": "kept"}, "operator")["job_id"]
    db.constrained = True
    with pytest.raises(sqlite3.OperationalError) as err:
        db.work_once(lambda _: {"size": "z" * 250_000})
    assert err.value.sqlite_errorcode == sqlite3.SQLITE_FULL
    assert db.get(ref)["result"] is None
    assert [row["event"] for row in db.audit(ref)] == ["claimed", "submitted"]
    now[0] += 2
    reopened = Store(path, clock=lambda: now[0])
    assert reopened.work_once(lambda payload: payload)
    assert reopened.get(ref)["result"] == {"evidence": "kept"}


def test_wal_live_backup_and_restore_leave_published_history_intact(tmp_path):
    path = tmp_path / "live.db"
    db = Store(path)
    first = db.submit({"refs": [{"input_sha256": "c" * 64}]}, "operator")["job_id"]
    with closing(sqlite3.connect(path, isolation_level=None)) as reader:
        reader.execute("BEGIN")
        assert reader.execute("SELECT status FROM jobs").fetchone() == ("queued",)
        # A writer can make progress while another connection has an open snapshot.
        assert db.work_once(lambda payload: payload)
        assert reader.execute("SELECT status FROM jobs").fetchone() == ("queued",)
        saved = tmp_path / "backup.sqlite3"
        snapshot(path, saved)
        assert not saved.with_name(saved.name + "-wal").exists()
    restored = tmp_path / "restored.sqlite3"
    snapshot(saved, restored, restoring=True)
    copy = Store(restored)
    assert copy.get(first) == db.get(first)
    assert copy.audit(first) == db.audit(first)
    assert copy.health()["worker_heartbeat_at"] is None
    with pytest.raises(FileExistsError):
        snapshot(saved, restored, restoring=True)
    broken = tmp_path / "broken.db"
    broken.write_bytes(b"not sqlite")
    with pytest.raises(sqlite3.DatabaseError):
        snapshot(broken, tmp_path / "not-published.db")
    assert not (tmp_path / "not-published.db").exists()


def test_shutdown_signal_drains_current_job_and_leaves_next_queued(tmp_path):
    db = Store(tmp_path / "shutdown.db")
    ids = [db.submit({}, "operator")["job_id"] for _ in range(2)]

    class OneShutdown:
        def work_once(self, _process):
            def finish(payload):
                signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
                return {"complete": True}

            return db.work_once(finish)

    before = signal.getsignal(signal.SIGTERM)
    passive_cli.run_worker(OneShutdown())
    assert signal.getsignal(signal.SIGTERM) == before
    assert [db.get(job)["status"] for job in ids] == ["succeeded", "queued"]


def test_api_secret_file_rotation_csrf_idempotency_and_passive_health(tmp_path, monkeypatch):
    path = tmp_path / "secret.txt"
    path.write_text(RESEARCHER_TOKEN, encoding="utf-8")
    monkeypatch.delenv("WEBSEC_API_TOKENS", raising=False)
    monkeypatch.delenv("WEBSEC_API_TOKEN", raising=False)
    monkeypatch.setenv("WEBSEC_API_TOKEN_FILE", str(path))
    monkeypatch.setenv("WEBSEC_API_ROLE", "researcher")
    monkeypatch.setenv("WEBSEC_PASSIVE_DB", str(tmp_path / "api.db"))
    client = TestClient(create_app())
    assert client.get("/health/passive").status_code == 503
    assert client.post("/api/auth/session", json={"token": RESEARCHER_TOKEN},
                       headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert client.post("/api/auth/session", json={"token": RESEARCHER_TOKEN}).status_code == 200
    headers = {"X-WebSec-Assessment": "1", "Idempotency-Key": "repeat-upload"}
    data = {"records": [{"url": "http://localhost:3000/", "method": "GET", "status": 200}]}
    assert client.post("/api/passive/jobs/http", headers={**headers, "Sec-Fetch-Site": "cross-site"},
                       json=data).status_code == 403
    assert client.post("/api/passive/jobs/http", headers={**headers, "Content-Encoding": "gzip"},
                       json=data).status_code == 415
    first = client.post("/api/passive/jobs/http", headers=headers, json=data)
    assert first.status_code == 202
    assert client.post("/api/passive/jobs/http", headers=headers, json=data).json() == first.json()
    assert client.post("/api/passive/jobs/http", headers=headers, json=[]).status_code == 409
    assert RESEARCHER_TOKEN[:4] + "…" not in first.text
    job = first.json()["job_id"]
    cancelled = client.post(f"/api/passive/jobs/{job}/cancel", headers=headers).json()
    assert cancelled["status"] == "cancelled" and cancelled["external_scan_stopped"] is False
    assert not passive_cli.store().work_once(lambda _: {})
    assert client.get("/health/passive").json() == {"database": "ok", "ready": True, "worker": "online"}
    path.write_text("new-local-only-token", encoding="utf-8")
    assert client.get("/api/passive/jobs").status_code == 401
    assert client.get("/api/passive/jobs", headers=auth_header("new-local-only-token")).status_code == 200


def test_login_rate_limit_is_not_scoped_to_unverified_authorization_header(monkeypatch):
    monkeypatch.setenv("WEBSEC_API_TOKENS", TOKEN_MAP_JSON)
    monkeypatch.setenv("WEBSEC_AUTH_RATE_LIMIT", "2")
    client = TestClient(create_app())
    body = {"token": "invalid-test-value"}
    for token in ("bad-token-01", "bad-token-02"):
        assert client.post("/api/auth/session", headers=auth_header(token), json=body).status_code == 401
    assert client.post("/api/auth/session", headers=auth_header("bad-token-03"), json=body).status_code == 429
