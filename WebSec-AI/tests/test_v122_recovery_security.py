"""V12.2 regressions for offline imports and a disposable assessment API."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import secrets
import sqlite3
import subprocess
import time
from contextlib import closing
from textwrap import dedent
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from src.pilot.passive import correlate, prepare_capture
from src.pilot.passive_cli import store
from src.web import auth, middleware
from src.web.app import create_app
from tests.conftest_auth import (
    ADMIN_TOKEN, ANALYST_TOKEN, RESEARCHER_TOKEN, TOKEN_MAP_JSON, VIEWER_TOKEN, auth_header,
)

JOBS = "/api/passive/jobs"
AUDIT = "/api/passive/audit"
SECRET = "offline-evidence-sentinel-not-a-real-secret"
HAR = json.dumps({
    "log": {
        "version": "1.2",
        "creator": {"name": "offline-test-fixture", "version": "1"},
        "entries": [{
            "startedDateTime": "2026-01-01T00:00:00Z",
            "request": {
                "method": "POST",
                "url": f"https://capture.invalid/catalog?session={SECRET}",
                "headers": [
                    {"name": "Authorization", "value": f"Bearer {SECRET}"},
                    {"name": "Cookie", "value": f"fixture={SECRET}"},
                ],
                "postData": {"text": SECRET, "mimeType": "text/plain"},
            },
            "response": {
                "status": 201,
                "headers": [{"name": "Set-Cookie", "value": f"fixture={SECRET}; Secure; HttpOnly"}],
                "content": {"text": SECRET, "mimeType": "application/json"},
            },
        }],
    },
}).encode("utf-8")
HAR_DIGEST = hashlib.sha256(HAR).hexdigest()


def _assert_har_report(result):
    assert result["inputs"] == [{"kind": "har", "sha256": HAR_DIGEST}]
    capture, = result["traffic"]
    assert (capture["url"], capture["method"], capture["status"]) == (
        "https://capture.invalid/catalog", "POST", 201,
    )
    assert capture["evidence_refs"] == [
        {"kind": "har", "collection": "log.entries", "index": 0, "input_sha256": HAR_DIGEST},
    ]
    assert capture["request"]["header_names"] == ["authorization", "cookie"]
    assert capture["response"]["cookies"] == {"count": 1, "secure": 1, "http_only": 1}
    assert result["tested_endpoints"] is None
    assert SECRET not in json.dumps(result)


@pytest.fixture
def api(tmp_path, monkeypatch):
    for key in ("WEBSEC_API_TOKEN", "WEBSEC_API_TOKEN_FILE", "WEBSEC_API_TOKENS_FILE",
                "WEBSEC_AUTH_FINGERPRINT_KEY", "WEBSEC_AUTH_FINGERPRINT_KEY_FILE"):
        monkeypatch.delenv(key, raising=False)
    for key, value in {
        "WEBSEC_ENV": "production",
        "WEBSEC_API_TOKENS": TOKEN_MAP_JSON,
        "WEBSEC_PASSIVE_DB": str(tmp_path / "disposable.sqlite3"),
        "WEBSEC_PASSIVE_MAX_PENDING": "32",
        "WEBSEC_PASSIVE_LEASE_SECONDS": "300",
        "WEBSEC_RATE_LIMIT": "0",
        "WEBSEC_AUTH_RATE_LIMIT": "0",
        "WEBSEC_RATE_WINDOW_SECONDS": "60",
        "WEBSEC_MAX_BODY_BYTES": "2000000",
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("WEBSEC_SESSION_STORE", str(tmp_path / "web_sessions.json"))
    auth.reset_sessions()
    monkeypatch.setattr(auth, "_sessions", {})
    # In-process HTTP with no socket and no app startup recovery against host reports.
    with closing(TestClient(create_app(), base_url="https://testserver")) as client:
        yield client


def _upload(api, token=RESEARCHER_TOKEN, *, content=HAR, **headers):
    return api.post(f"{JOBS}/har", content=content, headers={
        **auth_header(token), "Content-Type": "application/octet-stream", **headers,
    })


@pytest.mark.parametrize(("token", "statuses"), [
    (None, (401, 401, 401)),
    (VIEWER_TOKEN, (403, 403, 403)),
    (ANALYST_TOKEN, (200, 403, 403)),
    (RESEARCHER_TOKEN, (200, 202, 403)),
    (ADMIN_TOKEN, (200, 202, 200)),
], ids=["anonymous", "viewer", "analyst", "researcher", "admin"])
def test_passive_api_role_matrix(api, token, statuses):
    read_status, submit_status, audit_status = statuses
    queue = store()
    payload = prepare_capture(HAR, "har")
    finished = queue.submit(payload, "fixture")["job_id"]
    assert queue.work_once(correlate)
    queued = queue.submit(payload, "fixture")["job_id"]
    headers = auth_header(token) if token is not None else {}
    for path in (JOBS, f"{JOBS}/{finished}", f"{JOBS}/{finished}/report"):
        answer = api.get(path, headers=headers)
        assert answer.status_code == read_status
    upload = api.post(f"{JOBS}/har", headers={**headers, "Content-Type": "application/json"}, content=HAR)
    assert upload.status_code == submit_status
    cancelled = api.post(f"{JOBS}/{queued}/cancel", headers=headers)
    assert cancelled.status_code == (200 if submit_status == 202 else submit_status)
    if submit_status == 202:
        assert cancelled.json()["external_scan_stopped"] is False
    assert queue.get(queued)["status"] == ("cancelled" if submit_status == 202 else "queued")
    assert len(queue.list()) == (3 if submit_status == 202 else 2)
    for path in (AUDIT, f"{AUDIT}?job_id={finished}"):
        assert api.get(path, headers=headers).status_code == audit_status


def test_session_expires_server_side_at_ttl(api, monkeypatch):
    now = [1_800_000_000.0]
    monkeypatch.setattr(auth, "time", SimpleNamespace(time=lambda: now[0]))
    monkeypatch.setenv("WEBSEC_COOKIE_SECURE", "0")  # Production cannot opt out.
    issued = api.post("/api/auth/session", json={"token": RESEARCHER_TOKEN})
    assert issued.status_code == 200
    ttl = auth.SESSION_TTL_SECONDS
    assert issued.json()["expires_in"] == ttl
    cookie = issued.headers["set-cookie"]
    assert all(attr in cookie for attr in ("HttpOnly", "Secure", "SameSite=strict", f"Max-Age={ttl}"))
    explicit = {"Cookie": f"{auth.SESSION_COOKIE}={issued.cookies[auth.SESSION_COOKIE]}"}
    now[0] += ttl - 1
    assert api.get(JOBS, headers=explicit).status_code == 200
    now[0] += 1
    assert api.get(JOBS, headers=explicit).status_code == 401
    assert api.get("/api/auth/status", headers=explicit).json()["authenticated"] is False
    assert api.get(JOBS, headers=auth_header(RESEARCHER_TOKEN)).status_code == 200


def test_secret_files_reload_roles_and_fingerprint_key(api, tmp_path, monkeypatch):
    token_file, key_file = tmp_path / "roles.json", tmp_path / "fingerprint.key"
    token_file.write_text(TOKEN_MAP_JSON, encoding="utf-8")
    key_file.write_text("test-only-fingerprint-one", encoding="utf-8")
    monkeypatch.delenv("WEBSEC_API_TOKENS")
    monkeypatch.setenv("WEBSEC_API_TOKENS_FILE", str(token_file))
    monkeypatch.setenv("WEBSEC_AUTH_FINGERPRINT_KEY_FILE", str(key_file))

    def sign_in(role):
        response = api.post("/api/auth/session", json={"token": RESEARCHER_TOKEN})
        assert response.status_code == 200 and response.json()["role"] == role
        assert RESEARCHER_TOKEN not in response.text

    sign_in("researcher")
    first = _upload(api)
    assert first.status_code == 202
    token_file.write_text(json.dumps({RESEARCHER_TOKEN: "analyst"}), encoding="utf-8")
    assert api.get(JOBS).status_code == 401
    assert _upload(api).status_code == 403
    sign_in("analyst")
    key_file.write_text("test-only-fingerprint-two", encoding="utf-8")
    assert api.get(JOBS).status_code == 401
    token_file.write_text(json.dumps({RESEARCHER_TOKEN: "researcher"}), encoding="utf-8")
    second = _upload(api)
    assert second.status_code == 202 and second.json()["actor"] != first.json()["actor"]
    monkeypatch.setenv("WEBSEC_API_TOKENS", TOKEN_MAP_JSON)
    with closing(TestClient(create_app(), raise_server_exceptions=False)) as conflict:
        rejected = conflict.get(JOBS, headers=auth_header(RESEARCHER_TOKEN))
    assert rejected.status_code == 500
    assert rejected.json()["detail"]["error"] == "internal_error"
    assert RESEARCHER_TOKEN not in rejected.text and str(token_file) not in rejected.text


def test_rate_window_and_separate_bearer_buckets(api, monkeypatch):
    monkeypatch.setenv("WEBSEC_RATE_LIMIT", "2")
    now = [100.0]
    monkeypatch.setattr(middleware, "time", SimpleNamespace(monotonic=lambda: now[0]))
    with closing(TestClient(create_app())) as limited:
        headers = auth_header(RESEARCHER_TOKEN)
        assert [limited.get(JOBS, headers=headers).status_code for _ in range(2)] == [200, 200]
        denied = limited.get(JOBS, headers=headers)
        assert denied.status_code == 429 and denied.headers["Retry-After"] == "60"
        assert limited.get(JOBS, headers=auth_header(ANALYST_TOKEN)).status_code == 200
        now[0] += 60.01
        assert limited.get(JOBS, headers=headers).status_code == 200


def test_upload_contract_rejects_input_without_queue_or_audit_side_effects(api):
    for kwargs, expected, error in (
        ({"Content-Type": "multipart/form-data"}, 415, "unsupported_media_type"),
        ({"Content-Encoding": "gzip"}, 415, "unsupported_media_type"),
        ({"content": b'{"log":'}, 422, "invalid_evidence"),
        ({"content": iter([HAR, b" " * 1_000_000])}, 413, "upload_too_large"),
    ):
        response = _upload(api, **kwargs)
        assert response.status_code == expected
        assert response.json()["detail"]["error"] == error
    assert api.get(JOBS, headers=auth_header(ANALYST_TOKEN)).json()["jobs"] == []
    assert api.get(AUDIT, headers=auth_header()).json()["events"] == []


def test_redaction_before_storage_and_in_api_reports_audit_and_worker_logs(api, caplog, monkeypatch):
    queue = store()
    logger = logging.getLogger("websec.passive.jobs")
    # Capture the worker records even if a previous app lifespan disabled
    # propagation from the websec logger to pytest's root logger.
    monkeypatch.setattr(logger, "handlers", [caplog.handler])
    monkeypatch.setattr(logger, "propagate", False)
    key = "test-redaction-idempotency-key"
    answer = _upload(api, **{"Idempotency-Key": key})
    assert answer.status_code == 202
    job = answer.json()
    assert re.fullmatch(r"researcher:[0-9a-f]{32}", job["actor"])
    job_path = f"{JOBS}/{job['job_id']}"
    with closing(sqlite3.connect(os.environ["WEBSEC_PASSIVE_DB"])) as db:
        queued, saved_key = db.execute("SELECT payload_json, submission_key FROM jobs").fetchone()
        assert HAR_DIGEST in queued and SECRET not in queued and saved_key != key
        with caplog.at_level(logging.INFO, logger=logger.name):
            assert queue.work_once(correlate)
        assert db.execute("SELECT payload_json FROM jobs").fetchone() == (None,)
    report = api.get(f"{job_path}/report", headers=auth_header(ANALYST_TOKEN))
    assert report.status_code == 200
    _assert_har_report(report.json()["result"])
    audit = api.get(AUDIT, params={"job_id": job["job_id"]}, headers=auth_header())
    assert audit.status_code == 200
    assert [(row["event"], row["actor"], row["details"]["attempt"]) for row in audit.json()["events"]] == [
        ("succeeded", "worker", 1), ("claimed", "worker", 1), ("submitted", job["actor"], 0),
    ]
    visible = answer.text + report.text + audit.text + caplog.text
    for fmt in ("html", "md"):
        exported = api.get(f"{job_path}/report", params={"fmt": fmt}, headers=auth_header(ANALYST_TOKEN))
        assert exported.status_code == 200 and HAR_DIGEST in exported.text
        visible += exported.text
    assert "event=assessment_finished" in caplog.text
    assert all(value not in visible for value in (SECRET, RESEARCHER_TOKEN, key))


CLI = ("-m", "src.pilot.passive_cli")
CAPTURE = ("submit", "--capture", "har", "/input/capture.har", "--idempotency-key", "offline-same-file")
READ_QUEUE = """
import json, sys
from src.pilot.passive_cli import store
queue = store()
job_id = sys.argv[1] if len(sys.argv) > 1 else None
print(json.dumps({'jobs': queue.list(), 'job': queue.get(job_id) if job_id else None,
                  'audit': queue.audit(job_id)}))
"""


@pytest.fixture
def worker_container(tmp_path):
    image = os.environ.get("WEBSEC_DOCKER_WORKER_IMAGE")
    if not image:
        pytest.skip("Set WEBSEC_DOCKER_WORKER_IMAGE to a built passive-worker image.")
    prefix = f"websec-v122-recovery-{secrets.token_hex(6)}"
    names = {stage: f"{prefix}-{stage}" for stage in ("import", "claim", "restart")}
    volume = f"{prefix}-data"
    (tmp_path / "capture.har").write_bytes(HAR)

    def docker(*args, check=True):
        result = subprocess.run(["docker", *args], text=True, capture_output=True, timeout=30)
        if check:
            assert result.returncode == 0, result.stderr or result.stdout
        return result.stdout.strip()

    def run(*args, stage=None, uid=None, lease_seconds=8):
        flags = ["--detach", "--name", names[stage]] if stage else ["--rm"]
        if uid is not None:
            flags.extend(("--user", uid))
        return docker("run", *flags, "--init", "--network", "none", "--read-only",
                      "--env", f"WEBSEC_PASSIVE_LEASE_SECONDS={lease_seconds}",
                      "--mount", f"type=volume,source={volume},target=/var/lib/websec",
                      "--mount", f"type=bind,source={tmp_path},target=/input,readonly", image, "python", *args)

    docker("volume", "create", volume)
    try:
        yield SimpleNamespace(run=run, docker=docker, names=names)
    finally:
        docker("rm", "-f", *names.values(), check=False)
        docker("volume", "rm", volume)


def _wait_for(check, *, timeout=25):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if result := check():
            return result
        time.sleep(0.25)
    pytest.fail("Timed out waiting for the disposable container checkpoint")


def test_killed_offline_import_and_worker_resume_without_duplicate_publication(worker_container):
    docker, run, names = worker_container.docker, worker_container.run, worker_container.names
    for stage, hook, expected in (
        ("import", "assemble", "payload['inputs'][0]['kind'] == 'har'"),
        ("claim", "correlate", "payload['traffic'][0]['evidence_refs'][0]['kind'] == 'har'"),
    ):
        # Stop exactly after the real parser/correlator returns and before the
        # production Store commits. Only the test synchronization is injected.
        program = dedent(f"""
            import time
            from src.pilot import passive_cli as cli
            original = cli.{hook}
            def at_commit_boundary(*args):
                payload = original(*args)
                assert {expected}
                print("READY_TO_COMMIT", flush=True)
                time.sleep(60)
                return payload
            cli.{hook} = at_commit_boundary
            cli.main()
        """)
        args = CAPTURE if stage == "import" else ("worker", "--once")
        run("-c", program, *args, stage=stage)
        _wait_for(lambda: "READY_TO_COMMIT" in docker("logs", names[stage]))
        docker("kill", "--signal", "SIGKILL", names[stage])
        assert docker("inspect", "--format", "{{.State.ExitCode}}/{{.State.OOMKilled}}", names[stage]) == "137/false"
        if stage == "import":
            assert json.loads(run("-c", READ_QUEUE)) == {"jobs": [], "job": None, "audit": []}
            job_id = json.loads(run(*CLI, *CAPTURE))["job_id"]
    interrupted = json.loads(run("-c", READ_QUEUE, job_id))
    assert (interrupted["job"]["status"], interrupted["job"]["attempts"], interrupted["job"]["result"]) == (
        "running", 1, None,
    )
    assert [row["event"] for row in interrupted["audit"]] == ["claimed", "submitted"]
    run(*CLI, "worker", stage="restart")

    def read_recovered():
        state = json.loads(docker("exec", names["restart"], "python", "-c", READ_QUEUE, job_id))
        assert state["job"]["status"] in {"running", "succeeded"}
        return state if state["job"]["status"] == "succeeded" else None

    recovered = _wait_for(read_recovered)
    assert json.loads(run(*CLI, *CAPTURE))["job_id"] == job_id
    assert json.loads(run("-c", READ_QUEUE, job_id)) == recovered
    assert len(recovered["jobs"]) == 1 and recovered["job"]["attempts"] == 2
    _assert_har_report(recovered["job"]["result"])
    assert [(row["event"], row["details"]) for row in reversed(recovered["audit"])] == [
        ("submitted", {"attempt": 0, "reason": None}),
        ("claimed", {"attempt": 1, "reason": None}),
        ("requeued", {"attempt": 1, "reason": "lease_expired"}),
        ("claimed", {"attempt": 2, "reason": None}),
        ("succeeded", {"attempt": 2, "reason": None}),
    ]


def test_container_cancellation_fences_inflight_publication_and_duplicate_submission(worker_container):
    docker, run, names = worker_container.docker, worker_container.run, worker_container.names
    job_id = json.loads(run(*CLI, *CAPTURE))["job_id"]
    program = dedent("""
        import sys, time
        from src.pilot import passive_cli as cli
        job_id = sys.argv[1]
        original = cli.correlate
        def finish_after_cancel(*args):
            report = original(*args)
            assert report['inputs'][0]['kind'] == 'har'
            queue = cli.store()
            print("WAITING_TO_PUBLISH", flush=True)
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if queue.get(job_id)['status'] == 'cancelled':
                    print("RETURNING_AFTER_CANCEL", flush=True)
                    return report
                time.sleep(0.05)
            raise RuntimeError("The test did not cancel its active claim")
        cli.correlate = finish_after_cancel
        cli.main(['worker', '--once'])
    """)
    run("-c", program, job_id, stage="claim", lease_seconds=45)
    _wait_for(lambda: "WAITING_TO_PUBLISH" in docker("logs", names["claim"]))
    run("-c", dedent("""
        import sys
        from src.pilot.passive_cli import store
        queue = store()
        job_id = sys.argv[1]
        assert queue.get(job_id)['status'] == 'running'
        assert queue.cancel(job_id, 'fixture-operator')['status'] == 'cancelled'
    """), job_id)
    assert docker("wait", names["claim"]) == "0"
    assert "RETURNING_AFTER_CANCEL" in docker("logs", names["claim"])
    duplicate = json.loads(run(*CLI, *CAPTURE))
    assert (duplicate["job_id"], duplicate["status"]) == (job_id, "cancelled")
    state = json.loads(run("-c", READ_QUEUE, job_id))
    assert len(state["jobs"]) == 1
    assert (state["job"]["status"], state["job"]["attempts"], state["job"]["result"]) == ("cancelled", 1, None)
    assert [row["event"] for row in state["audit"]] == ["cancelled", "claimed", "submitted"]


def test_linux_backup_and_restore_are_private_to_runtime_uid(worker_container):
    run = worker_container.run
    run(*CLI, *CAPTURE)
    snapshot = "/var/lib/websec/passive/snapshot.sqlite3"
    restored = "/var/lib/websec/passive/restored.sqlite3"
    run(*CLI, "backup", snapshot)
    run(*CLI, "restore", snapshot, restored)
    run("-c", dedent("""
        import os, sqlite3, sys
        from pathlib import Path
        for filename in sys.argv[1:]:
            path = Path(filename)
            assert path.parent.stat().st_mode & 0o777 == 0o700
            st = path.stat()
            assert st.st_uid == os.getuid() == 10001
            assert st.st_mode & 0o777 == 0o600
            with sqlite3.connect(path.as_uri() + '?mode=ro', uri=True) as db:
                assert db.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
                assert db.execute('SELECT status FROM jobs').fetchall() == [('queued',)]
    """), snapshot, restored)
    run("-c", dedent("""
        import os, sys
        assert os.getuid() == 10002
        for filename in sys.argv[1:]:
            try:
                with open(filename, 'rb') as db:
                    db.read(1)
            except PermissionError:
                continue
            raise AssertionError('Backup or restore is readable by an unrelated UID')
    """), snapshot, restored, uid="10002:10002")
