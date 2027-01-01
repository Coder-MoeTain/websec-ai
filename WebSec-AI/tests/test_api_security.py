"""Security tests for auth, RBAC, rate limits, health, and bind policy."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.web.app import create_app
from src.web.auth import public_bind_allowed
from src.web import jobs
from tests.conftest_auth import (
    ADMIN_TOKEN,
    ANALYST_TOKEN,
    RESEARCHER_TOKEN,
    TOKEN_MAP_JSON,
    VIEWER_TOKEN,
    auth_header,
)


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    web_dir = tmp_path / "web"
    web_dir.mkdir()
    monkeypatch.setenv("WEBSEC_API_TOKENS", TOKEN_MAP_JSON)
    monkeypatch.setenv("WEBSEC_REQUIRE_AUTH", "1")
    monkeypatch.setenv("WEBSEC_OPEN_ACCESS", "0")
    monkeypatch.setenv("WEBSEC_RATE_LIMIT", "1000")
    monkeypatch.setattr(jobs, "WEB_REPORTS", web_dir)
    monkeypatch.setattr(jobs, "TRAIN_STATE", web_dir / "train_job.json")
    monkeypatch.setattr(jobs, "TRAIN_LOG", web_dir / "train_job.log")
    monkeypatch.setattr(jobs, "EVAL_STATE", web_dir / "eval_job.json")
    monkeypatch.setattr(jobs, "EVAL_LOG", web_dir / "eval_job.log")
    monkeypatch.setattr(jobs, "_train_process", None)
    app = create_app()
    with TestClient(app) as test_client:
        yield test_client


def test_unauthenticated_api_returns_401(client: TestClient):
    response = client.get("/api/status")
    assert response.status_code == 401
    assert response.json()["detail"]["error"] == "unauthorized"


def test_health_live_unauthenticated(client: TestClient):
    response = client.get("/health/live")
    assert response.status_code == 200
    assert response.json()["live"] is True
    assert "X-Request-ID" in response.headers
    assert response.headers.get("X-Content-Type-Options") == "nosniff"


def test_rbac_viewer_cannot_train(client: TestClient):
    response = client.post(
        "/api/train/start",
        json={"confirm": True, "max_steps": 1},
        headers=auth_header(VIEWER_TOKEN),
    )
    assert response.status_code == 403
    assert response.json()["detail"]["error"] == "forbidden"


def test_rbac_analyst_cannot_evaluate(client: TestClient):
    response = client.post("/api/evaluate/run", json={"device": "cpu"}, headers=auth_header(ANALYST_TOKEN))
    assert response.status_code == 403


def test_rbac_researcher_can_read_status(client: TestClient):
    response = client.get("/api/status", headers=auth_header(RESEARCHER_TOKEN))
    assert response.status_code == 200


def test_rbac_viewer_cannot_export(client: TestClient):
    response = client.get("/api/experiments/export", headers=auth_header(VIEWER_TOKEN))
    assert response.status_code == 403


def test_session_cookie_auth(client: TestClient):
    response = client.post("/api/auth/session", json={"token": ADMIN_TOKEN})
    assert response.status_code == 200
    assert response.json()["role"] == "admin"
    # Cookie should authenticate subsequent reads without Authorization header.
    response2 = client.get("/api/status")
    assert response2.status_code == 200


def test_oversized_body_rejected(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("WEBSEC_MAX_BODY_BYTES", "64")
    app = create_app()
    with TestClient(app) as limited:
        response = limited.post(
            "/api/detect",
            headers={**auth_header(), "Content-Length": "1000"},
            content=b"x" * 1000,
        )
        assert response.status_code == 413


def test_rate_limit_is_off_by_default(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setenv("WEBSEC_API_TOKENS", TOKEN_MAP_JSON)
    monkeypatch.delenv("WEBSEC_RATE_LIMIT", raising=False)
    web_dir = tmp_path / "web"
    web_dir.mkdir()
    monkeypatch.setattr(jobs, "WEB_REPORTS", web_dir)
    monkeypatch.setattr(jobs, "TRAIN_STATE", web_dir / "train_job.json")
    monkeypatch.setattr(jobs, "TRAIN_LOG", web_dir / "train_job.log")
    monkeypatch.setattr(jobs, "EVAL_STATE", web_dir / "eval_job.json")
    monkeypatch.setattr(jobs, "EVAL_LOG", web_dir / "eval_job.log")
    app = create_app()
    with TestClient(app) as client:
        codes = [client.get("/api/auth/status").status_code for _ in range(30)]
    assert codes == [200] * 30


def test_rate_limit_triggers(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setenv("WEBSEC_API_TOKENS", TOKEN_MAP_JSON)
    monkeypatch.setenv("WEBSEC_RATE_LIMIT", "3")
    monkeypatch.setenv("WEBSEC_RATE_WINDOW_SECONDS", "60")
    web_dir = tmp_path / "web"
    web_dir.mkdir()
    monkeypatch.setattr(jobs, "WEB_REPORTS", web_dir)
    monkeypatch.setattr(jobs, "TRAIN_STATE", web_dir / "train_job.json")
    monkeypatch.setattr(jobs, "TRAIN_LOG", web_dir / "train_job.log")
    monkeypatch.setattr(jobs, "EVAL_STATE", web_dir / "eval_job.json")
    monkeypatch.setattr(jobs, "EVAL_LOG", web_dir / "eval_job.log")
    app = create_app()
    with TestClient(app) as client:
        codes = [client.get("/api/auth/status").status_code for _ in range(5)]
        assert 429 in codes


def test_static_assets_do_not_consume_the_api_rate_limit(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setenv("WEBSEC_API_TOKENS", TOKEN_MAP_JSON)
    monkeypatch.setenv("WEBSEC_RATE_LIMIT", "1")
    monkeypatch.setenv("WEBSEC_RATE_WINDOW_SECONDS", "60")
    web_dir = tmp_path / "web"
    web_dir.mkdir()
    monkeypatch.setattr(jobs, "WEB_REPORTS", web_dir)
    monkeypatch.setattr(jobs, "TRAIN_STATE", web_dir / "train_job.json")
    monkeypatch.setattr(jobs, "TRAIN_LOG", web_dir / "train_job.log")
    monkeypatch.setattr(jobs, "EVAL_STATE", web_dir / "eval_job.json")
    monkeypatch.setattr(jobs, "EVAL_LOG", web_dir / "eval_job.log")
    app = create_app()
    with TestClient(app) as client:
        assert client.get("/static/console.js").status_code == 200
        assert client.get("/static/console.css").status_code == 200
        assert client.get("/api/auth/status").status_code == 200
        assert client.get("/api/auth/status").status_code == 429


def test_public_bind_requires_auth(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("WEBSEC_API_TOKENS", raising=False)
    monkeypatch.delenv("WEBSEC_API_TOKEN", raising=False)
    monkeypatch.delenv("WEBSEC_ALLOW_PUBLIC_BIND", raising=False)
    ok, _reason = public_bind_allowed("0.0.0.0")
    assert ok is False
    monkeypatch.setenv("WEBSEC_ALLOW_PUBLIC_BIND", "1")
    monkeypatch.setenv("WEBSEC_API_TOKEN", "secret-token-value")
    ok2, _ = public_bind_allowed("0.0.0.0")
    assert ok2 is True


def test_open_access_without_tokens(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.delenv("WEBSEC_API_TOKENS", raising=False)
    monkeypatch.delenv("WEBSEC_API_TOKEN", raising=False)
    monkeypatch.delenv("WEBSEC_ENV", raising=False)
    monkeypatch.delenv("WEBSEC_PRODUCTION", raising=False)
    web_dir = tmp_path / "web"
    web_dir.mkdir()
    monkeypatch.setattr(jobs, "WEB_REPORTS", web_dir)
    monkeypatch.setattr(jobs, "TRAIN_STATE", web_dir / "train_job.json")
    monkeypatch.setattr(jobs, "TRAIN_LOG", web_dir / "train_job.log")
    monkeypatch.setattr(jobs, "EVAL_STATE", web_dir / "eval_job.json")
    monkeypatch.setattr(jobs, "EVAL_LOG", web_dir / "eval_job.log")
    app = create_app()
    with TestClient(app) as client:
        status = client.get("/api/auth/status")
        assert status.status_code == 200
        body = status.json()
        assert body["open_access"] is True
        assert body["role"] == "admin"
        response = client.get("/api/status")
        assert response.status_code == 200


def test_production_without_tokens_returns_503(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.delenv("WEBSEC_API_TOKENS", raising=False)
    monkeypatch.delenv("WEBSEC_API_TOKEN", raising=False)
    monkeypatch.setenv("WEBSEC_ENV", "production")
    web_dir = tmp_path / "web"
    web_dir.mkdir()
    monkeypatch.setattr(jobs, "WEB_REPORTS", web_dir)
    monkeypatch.setattr(jobs, "TRAIN_STATE", web_dir / "train_job.json")
    monkeypatch.setattr(jobs, "TRAIN_LOG", web_dir / "train_job.log")
    monkeypatch.setattr(jobs, "EVAL_STATE", web_dir / "eval_job.json")
    monkeypatch.setattr(jobs, "EVAL_LOG", web_dir / "eval_job.log")
    app = create_app()
    with TestClient(app) as client:
        response = client.get("/api/status")
        assert response.status_code == 503
        assert response.json()["detail"]["error"] == "auth_not_configured"


@pytest.mark.parametrize("setting", [None, "0", "invalid"])
def test_configured_tokens_require_auth_by_default(monkeypatch, setting):
    from src.web.auth import open_access_allowed

    monkeypatch.delenv("WEBSEC_REQUIRE_AUTH", raising=False)
    monkeypatch.delenv("WEBSEC_OPEN_ACCESS", raising=False)
    monkeypatch.setenv("WEBSEC_API_TOKENS", TOKEN_MAP_JSON)
    if setting is not None:
        monkeypatch.setenv("WEBSEC_OPEN_ACCESS", setting)
    assert not open_access_allowed()
