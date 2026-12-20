"""Negative tests for the version 7 security remediation."""

from __future__ import annotations

import asyncio
import time
from collections import deque
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.web.app import create_app
from src.web.auth import cookie_settings, create_session, revoke_session
from src.web.middleware import RateLimitMiddleware, RequestContextMiddleware, cors_origins, rate_identity
from src.web import jobs
from tests.conftest_auth import (
    ADMIN_TOKEN,
    ANALYST_TOKEN,
    RESEARCHER_TOKEN,
    TOKEN_MAP_JSON,
    VIEWER_TOKEN,
    auth_header,
)


def _isolate(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    web_dir = tmp_path / "web"
    web_dir.mkdir()
    monkeypatch.setenv("WEBSEC_API_TOKENS", TOKEN_MAP_JSON)
    monkeypatch.setenv("WEBSEC_REQUIRE_AUTH", "1")
    monkeypatch.setenv("WEBSEC_OPEN_ACCESS", "0")
    monkeypatch.setenv("WEBSEC_RATE_LIMIT", "1000")
    monkeypatch.delenv("WEBSEC_ENV", raising=False)
    monkeypatch.delenv("WEBSEC_PRODUCTION", raising=False)
    monkeypatch.setenv("WEBSEC_SESSION_STORE", str(tmp_path / "web_sessions.json"))
    from src.web.auth import reset_sessions

    reset_sessions()
    monkeypatch.setattr(jobs, "WEB_REPORTS", web_dir)
    monkeypatch.setattr(jobs, "TRAIN_STATE", web_dir / "train_job.json")
    monkeypatch.setattr(jobs, "TRAIN_LOG", web_dir / "train_job.log")
    monkeypatch.setattr(jobs, "EVAL_STATE", web_dir / "eval_job.json")
    monkeypatch.setattr(jobs, "EVAL_LOG", web_dir / "eval_job.log")
    monkeypatch.setattr(jobs, "_train_process", None)


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _isolate(monkeypatch, tmp_path)
    app = create_app()
    with TestClient(app) as test_client:
        yield test_client


def _scope(headers: list[tuple[bytes, bytes]] | None = None) -> dict:
    return {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/api/detect",
        "raw_path": b"/api/detect",
        "query_string": b"",
        "headers": headers or [],
        "client": ("127.0.0.1", 1234),
        "server": ("127.0.0.1", 8765),
    }


def test_streaming_body_over_limit_without_content_length():
    async def app(scope, receive, send):
        del scope
        while True:
            message = await receive()
            if message["type"] == "http.request" and not message.get("more_body", False):
                break
        payload = b'{"ok":true}'
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": payload})

    wrapped = RequestContextMiddleware(app, max_body_bytes=8)
    sent: list[dict] = []

    async def receive():
        step = getattr(receive, "step", 0)
        receive.step = step + 1
        if step == 0:
            return {"type": "http.request", "body": b"12345", "more_body": True}
        return {"type": "http.request", "body": b"67890", "more_body": False}

    async def send(message):
        sent.append(message)

    asyncio.run(wrapped(_scope(), receive, send))
    assert sent[0]["status"] == 413


def test_understated_content_length_does_not_bypass_limit():
    async def app(scope, receive, send):
        del scope, receive
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    wrapped = RequestContextMiddleware(app, max_body_bytes=8)
    sent: list[dict] = []

    async def receive():
        return {"type": "http.request", "body": b"0123456789abcdef", "more_body": False}

    async def send(message):
        sent.append(message)

    scope = _scope([(b"content-length", b"4")])
    asyncio.run(wrapped(scope, receive, send))
    assert sent[0]["status"] == 413


def test_event_stream_flushes_and_disconnect_does_not_spin():
    """SSE must pass through, and a later receive must wait on the real connection."""
    calls = {"n": 0}

    async def receive():
        calls["n"] += 1
        if calls["n"] == 1:
            return {"type": "http.request", "body": b"", "more_body": False}
        return {"type": "http.disconnect"}

    async def app(scope, receive, send):
        del scope
        first = await receive()
        assert first["type"] == "http.request"
        second = await receive()
        assert second["type"] == "http.disconnect"
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"text/event-stream")],
            }
        )
        await send({"type": "http.response.body", "body": b"event: live\ndata: {}\n\n", "more_body": True})
        await send({"type": "http.response.body", "body": b"", "more_body": False})

    wrapped = RequestContextMiddleware(app, max_body_bytes=1024)
    sent: list[dict] = []

    async def send(message):
        sent.append(message)

    asyncio.run(wrapped(_scope(), receive, send))
    assert calls["n"] == 2
    assert sent[0]["type"] == "http.response.start"
    chunk = next(message for message in sent if message["type"] == "http.response.body" and message.get("body"))
    assert chunk["body"].startswith(b"event: live")
    assert chunk.get("more_body") is True


def test_rate_identities_do_not_use_token_prefix():
    left = rate_identity(_scope([(b"authorization", b"Bearer aaaaaaaa-one-unique")]))
    right = rate_identity(_scope([(b"authorization", b"Bearer aaaaaaaa-two-unique")]))
    assert left != right
    assert "aaaaaaaa" not in left


def test_prefix_collision_does_not_share_rate_bucket(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("WEBSEC_API_TOKENS", TOKEN_MAP_JSON)
    monkeypatch.setenv("WEBSEC_RATE_LIMIT", "2")
    monkeypatch.setenv("WEBSEC_RATE_WINDOW_SECONDS", "60")
    app = create_app()
    with TestClient(app) as client:
        first = [client.get("/api/auth/status", headers={"Authorization": "Bearer aaaaaaaa-one"}).status_code for _ in range(3)]
        second = client.get("/api/auth/status", headers={"Authorization": "Bearer aaaaaaaa-two"})
    assert first[-1] == 429
    assert second.status_code == 200


def test_rate_limit_buckets_are_pruned():
    middleware = RateLimitMiddleware(lambda scope, receive, send: None, limit=3, window_seconds=5)
    middleware._hits["expired"] = deque([time.monotonic() - 30])
    middleware.prune()
    assert "expired" not in middleware._hits
    now = time.monotonic()
    for index in range(5000):
        middleware._hits[f"id-{index}"] = deque([now])
    middleware.prune(now)
    assert len(middleware._hits) <= 4096


def test_public_status_has_no_absolute_paths(client: TestClient):
    response = client.get("/api/status", headers=auth_header())
    assert response.status_code == 200
    text = response.text
    assert not _has_absolute_path(text)


def test_health_endpoints_minimize_disclosure(client: TestClient):
    for path in ("/health/live", "/health/ready", "/health/model", "/health/storage"):
        response = client.get(path)
        assert response.status_code == 200
        body = response.text.lower()
        assert "sha256" not in body
        assert not _has_absolute_path(response.text)
        assert "traceback" not in body


def test_ready_fails_when_splits_are_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from src.web import health

    data = tmp_path / "data"
    reports = tmp_path / "reports"
    data.mkdir()
    reports.mkdir()
    monkeypatch.setattr(health, "DATA_DIR", data)
    monkeypatch.setattr(health, "REPORTS_DIR", reports)
    monkeypatch.setenv("WEBSEC_API_TOKEN", "x" * 16)
    payload = health.readiness_payload()
    assert payload["ready"] is False
    assert "splits_dir" in payload["failed_checks"]


def test_production_cookie_is_secure_httponly_and_strict(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("WEBSEC_ENV", "production")
    monkeypatch.setenv("WEBSEC_COOKIE_SECURE", "0")
    settings = cookie_settings()
    assert settings["secure"] is True
    assert settings["httponly"] is True
    assert settings["samesite"] == "strict"
    app = create_app()
    with TestClient(app) as client:
        response = client.post("/api/auth/session", json={"token": ADMIN_TOKEN})
    assert response.status_code == 200
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "secure" in cookie
    assert "samesite=strict" in cookie
    assert ADMIN_TOKEN not in response.headers["set-cookie"]
    assert ADMIN_TOKEN not in response.text


def test_logout_revokes_session_and_expired_session_is_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.delenv("WEBSEC_ENV", raising=False)
    app = create_app()
    with TestClient(app) as client:
        logged_in = client.post("/api/auth/session", json={"token": VIEWER_TOKEN})
        assert logged_in.status_code == 200
        assert client.get("/api/status").status_code == 200
        logged_out = client.post("/api/auth/logout")
        assert logged_out.status_code == 200
        assert client.get("/api/status").status_code == 401

    issued = create_session(ADMIN_TOKEN)
    assert issued is not None
    sid, _principal = issued
    from src.web import auth

    auth._sessions[sid]["expires_at"] = time.time() - 5
    assert auth.principal_from_session(sid) is None
    revoke_session(sid)


@pytest.mark.parametrize(
    ("method", "path", "token", "expected"),
    [
        ("get", "/api/train/status", None, 401),
        ("post", "/api/train/stop", VIEWER_TOKEN, 403),
        ("post", "/api/evaluate/stop", ANALYST_TOKEN, 403),
        ("get", "/api/experiments/export", RESEARCHER_TOKEN, 403),
        ("get", "/api/experiments/export", ANALYST_TOKEN, 403),
        ("post", "/api/detect", VIEWER_TOKEN, 403),
        ("get", "/api/evaluate/status", None, 401),
        ("get", "/api/experiments/export", ADMIN_TOKEN, 200),
        ("get", "/api/train/status", VIEWER_TOKEN, 200),
    ],
)
def test_endpoint_authorization(client: TestClient, method: str, path: str, token: str | None, expected: int):
    headers = auth_header(token) if token else {}
    kwargs = {"headers": headers}
    if method == "post" and path == "/api/detect":
        kwargs["json"] = {"source_code": "x = 1\n", "language": "python"}
    response = getattr(client, method)(path, **kwargs)
    assert response.status_code == expected


def test_cors_rejects_wildcard_and_untrusted_schemes(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("WEBSEC_CORS_ORIGINS", "*, https://console.example")
    assert cors_origins() == ["https://console.example"]
    monkeypatch.setenv("WEBSEC_ENV", "production")
    monkeypatch.setenv("WEBSEC_CORS_ORIGINS", "http://evil.example, https://console.example")
    assert cors_origins() == ["https://console.example"]


def test_invalid_request_id_is_not_reflected_and_errors_hide_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _isolate(monkeypatch, tmp_path)
    app = create_app()
    # Starlette re-raises after the 500 handler so servers can log it. The client
    # still receives the sanitized body when server exceptions are not re-raised.
    with TestClient(app, raise_server_exceptions=False) as client:
        ok = client.get("/api/auth/status", headers={"X-Request-ID": "abcDEF12_ok"})
        assert ok.headers["x-request-id"] == "abcDEF12_ok"
        rejected = client.get("/api/auth/status", headers={"X-Request-ID": "../etc/passwd"})
        assert rejected.headers["x-request-id"] != "../etc/passwd"
        assert "content-security-policy" in {key.lower() for key in rejected.headers}
        assert "script-src 'self'" in rejected.headers["content-security-policy"]
        assert "script-src 'unsafe-inline'" not in rejected.headers["content-security-policy"]

        def explode():
            raise RuntimeError(r"E:\secret\models\best.pt token=supersecret")

        monkeypatch.setattr("src.web.api.status_payload", explode)
        failed = client.get("/api/status", headers=auth_header())
    assert failed.status_code == 500
    assert "best.pt" not in failed.text
    assert "supersecret" not in failed.text
    assert "Traceback" not in failed.text
    assert failed.json()["detail"]["request_id"]


def _has_absolute_path(text: str) -> bool:
    import re

    if re.search(r"[A-Za-z]:[\\/]", text):
        return True
    if "\\\\" in text:
        return True
    return "/app/" in text or "/home/" in text or "/tmp/" in text
