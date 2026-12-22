"""Read-only hardening console router. Mounted on a throwaway app (app.py untouched)."""

from __future__ import annotations

import os

import pytest

fastapi = pytest.importorskip("fastapi")
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from src.web.hardening_api import include_hardening_routes, router  # noqa: E402


@pytest.fixture
def client(monkeypatch) -> TestClient:
    # Non-production -> open_access_allowed() is True, so the read guard passes
    # without a token (same posture the console uses in the lab).
    monkeypatch.delenv("WEBSEC_PRODUCTION", raising=False)
    monkeypatch.delenv("WEBSEC_REQUIRE_AUTH", raising=False)
    monkeypatch.delenv("WEBSEC_OPEN_ACCESS", raising=False)
    monkeypatch.setenv("WEBSEC_ENV", "development")
    app = FastAPI()
    include_hardening_routes(app)
    return TestClient(app)


def test_status_lists_all_clusters(client) -> None:
    r = client.get("/api/v1/hardening/status")
    assert r.status_code == 200
    body = r.json()
    for cluster in (
        "hardening_v1", "evidence_binding_v1", "console_hardening_v1",
        "ops_safety_v1", "offensive_lab_v1", "jepa_v1", "containment_v1",
    ):
        assert body["clusters"][cluster] is True
    assert body["jepa"]["mode"] in {"off", "shadow", "active"}


def test_offensive_disabled_by_default(client, monkeypatch) -> None:
    monkeypatch.delenv("WEBSEC_OFFENSIVE_LAB", raising=False)
    r = client.get("/api/v1/hardening/offensive/status")
    assert r.status_code == 200
    body = r.json()
    assert body["enabled"] is False
    assert body["default_deny"] is True
    assert body["lab_target"] == "http://127.0.0.1:3000"
    assert any(t["name"] == "sqlmap" for t in body["tools"])


def test_containment_policy_is_locked_down(client) -> None:
    r = client.get("/api/v1/hardening/containment/policy")
    assert r.status_code == 200
    body = r.json()
    assert body["deny_all_other_egress"] is True
    assert body["egress_allowlist"] == [{"host": "127.0.0.1", "port": 3000}]


def test_egress_check_allows_lab_denies_external(client) -> None:
    ok = client.get("/api/v1/hardening/egress/check", params={"target": "http://127.0.0.1:3000/x"}).json()
    assert ok["allowed"] is True
    bad = client.get("/api/v1/hardening/egress/check", params={"target": "http://evil.example/"}).json()
    assert bad["allowed"] is False


def test_coverage_summary_never_500s(client) -> None:
    r = client.get("/api/v1/hardening/coverage/summary")
    assert r.status_code == 200
    assert isinstance(r.json(), dict)


def test_jepa_status_advisory(client) -> None:
    r = client.get("/api/v1/hardening/jepa/status")
    assert r.status_code == 200
    assert r.json()["advisory_only"] is True
