"""Offline API tests for Phase 8 Command Center — no scanner execution."""

from __future__ import annotations

from fastapi.testclient import TestClient

from src.web.app import create_app


def test_command_center_status_and_no_start():
    app = create_app()
    client = TestClient(app)
    r = client.get("/api/research/command-center/status")
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["authorization"]["live_session_authorized"] is False
    assert body["assessment"]["progress_percent"] is None
    assert any(t["tool_id"] == "nmap_scan" for t in body["tools"])

    start = client.post("/api/research/command-center/assessment/start")
    assert start.status_code == 200
    assert start.json()["started"] is False
    assert "forbidden" in start.json()["error"]


def test_executions_and_stdout_from_pilot():
    app = create_app()
    client = TestClient(app)
    ex = client.get("/api/research/command-center/executions")
    assert ex.status_code == 200
    arts = ex.json()["executions"]
    if not arts:
        return
    eid = arts[0]["execution_id"]
    out = client.get(f"/api/research/command-center/executions/{eid}/stdout")
    assert out.status_code == 200
    assert len(out.content) > 0


def test_findings_confirmed_zero():
    app = create_app()
    client = TestClient(app)
    r = client.get("/api/research/command-center/findings")
    assert r.status_code == 200
    assert r.json()["buckets"]["CONFIRMED"]["n"] == 0


def test_tools_lynis_prowler_out_of_scope_not_auth_blocked():
    app = create_app()
    client = TestClient(app)
    tools = {t["tool_id"]: t for t in client.get("/api/research/command-center/tools").json()["tools"]}
    assert tools["prowler_scan"]["status"] == "OUT_OF_SCOPE"
    assert tools["prowler_scan"]["detail"] == "excluded_web_only_scope"
    assert tools["lynis_audit"]["scope_status"] == "IN_SCOPE"
    assert tools["nikto_scan"]["status"] == "NOT_INSTALLED"
    assert tools["sqlmap_scan"]["status"] in {"NOT_INSTALLED", "IDLE"}
    assert tools["nmap_scan"]["status"] == "COMPLETED"


def test_replay_events_are_recorded_not_live():
    from research.phase8_command_center_v1 import service as svc

    first = next(svc.replay_events())
    assert first["source"] == "RECORDED_PILOT_REPLAY"
    assert first["mock_fixture"] is False
    assert first["progress_percent"] is None
    status = svc.status_payload()
    assert status["sse"]["mode"] == "dual_recorded_and_live"
    assert "recorded_replay" in status["sse"]
    assert "live_session" in status["sse"]
    # Live scan stream exists; feature defaults on for local lab (execution still needs authz)
    from src.web.command_center.live_policy import clear_live_policy_cache
    import os

    os.environ.pop("WEBSEC_CC_ALLOW_LIVE_SCAN", None)
    clear_live_policy_cache()
    status = svc.status_payload()
    assert status["sse"]["live_scan_gate_open"] is True
    assert status["live_authorization"]["live_infer_gate_open"] is False
