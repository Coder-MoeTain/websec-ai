"""Live Command Center session tests — no scanners, no GPU."""

from __future__ import annotations

import os
from uuid import uuid4

from fastapi.testclient import TestClient

from src.web.app import create_app


def _client() -> TestClient:
    return TestClient(create_app())


def _seed_nmap(session_id: str) -> dict:
    return {
        "schema_version": "websec_tool_selection_decision_v1.0.0",
        "session_id": session_id,
        "decision_id": f"dec_{uuid4().hex[:8]}",
        "decision_kind": "tool_proposal",
        "assessment_objective": "Discover service on authorized local lab port 3000",
        "proposal": {
            "schema_version": "websec_tool_proposal_v1.0.0",
            "session_id": session_id,
            "proposal_id": f"prop_{uuid4().hex[:8]}",
            "objective": "Port/service discovery of 127.0.0.1:3000",
            "tool_id": "nmap_scan",
            "tool_arguments": {
                "operation": "port_scan",
                "target": "127.0.0.1",
                "ports": "3000",
            },
            "target_scope": {"host": "127.0.0.1", "port": 3000, "url": "http://127.0.0.1:3000"},
            "rationale": "Need service discovery before web assessment",
            "expected_observation": "open_ports_and_service_banner",
            "risk_class": "passive",
            "required_authorization": {
                "needs_lab_authorization": True,
                "needs_real_scanner_flag": True,
            },
            "expected_artifact_types": ["application/xml", "text/plain"],
            "stop_condition": "single_host_port_3000_complete",
        },
    }


def test_create_session_rejects_non_lab_target():
    c = _client()
    r = c.post(
        "/api/research/command-center/live/sessions",
        json={
            "target_url": "http://example.com",
            "user_approval_ref": "TEST-REF",
        },
    )
    assert r.status_code == 400


def test_live_session_missing_authorization_blocks():
    c = _client()
    created = c.post(
        "/api/research/command-center/live/sessions",
        json={"target_url": "http://127.0.0.1:3000", "user_approval_ref": "TEST-NO-AUTH"},
    )
    assert created.status_code == 200
    sid = created.json()["session"]["session_id"]
    started = c.post(
        f"/api/research/command-center/live/sessions/{sid}/start",
        json={"seed_decision": _seed_nmap(sid)},
    )
    assert started.status_code == 200
    body = started.json()["session"]
    assert body["status"] == "BLOCKED"
    events = c.get(f"/api/research/command-center/live/sessions/{sid}/events").json()["events"]
    types = [e["event_type"] for e in events]
    assert "assessment.started" in types
    assert "authorization.rejected" in types
    assert "assessment.completed" in types
    assert all(e.get("recorded") is False for e in events)
    assert all(e.get("source") == "LIVE_SESSION" for e in events)


def test_authorization_rejection_wrong_tool_scope():
    c = _client()
    created = c.post(
        "/api/research/command-center/live/sessions",
        json={"target_url": "http://127.0.0.1:3000", "user_approval_ref": "TEST-AUTH-REJECT"},
    )
    sid = created.json()["session"]["session_id"]
    auth = c.post(
        f"/api/research/command-center/live/sessions/{sid}/authorize",
        json={"use_default_lab_template": True, "allow_real_scanner_execution": True},
    )
    assert auth.status_code == 200
    # Invalid proposal: unknown tool
    bad = _seed_nmap(sid)
    bad["proposal"]["tool_id"] = "not_a_real_tool"
    bad["proposal"]["tool_arguments"] = {"operation": "version"}
    started = c.post(
        f"/api/research/command-center/live/sessions/{sid}/start",
        json={"seed_decision": bad},
    )
    assert started.json()["session"]["status"] in {"FAILED", "BLOCKED"}
    events = c.get(f"/api/research/command-center/live/sessions/{sid}/events").json()["events"]
    assert any(e["event_type"] == "tool.schema_validated" for e in events)


def test_valid_proposal_auth_approved_but_scan_gate_blocks_execution():
    """Explicit disable still blocks execution even when auth allows scanners."""
    from src.web.command_center.live_policy import clear_live_policy_cache

    os.environ["WEBSEC_CC_ALLOW_LIVE_SCAN"] = "0"
    clear_live_policy_cache()
    try:
        c = _client()
        created = c.post(
            "/api/research/command-center/live/sessions",
            json={"target_url": "http://127.0.0.1:3000", "user_approval_ref": "TEST-GATE"},
        )
        sid = created.json()["session"]["session_id"]
        assert (
            c.post(
                f"/api/research/command-center/live/sessions/{sid}/authorize",
                json={"use_default_lab_template": True, "allow_real_scanner_execution": True},
            ).status_code
            == 200
        )
        started = c.post(
            f"/api/research/command-center/live/sessions/{sid}/start",
            json={"seed_decision": _seed_nmap(sid)},
        )
        sess = started.json()["session"]
        assert sess["status"] == "BLOCKED"
        assert sess["live_scan_gate_open"] is False
        events = c.get(f"/api/research/command-center/live/sessions/{sid}/events").json()["events"]
        types = [e["event_type"] for e in events]
        assert "tool.proposed" in types
        assert "tool.schema_validated" in types
        assert "authorization.approved" in types
        assert "tool.execution_blocked" in types
        assert "tool.execution_started" not in types  # must not pretend execution started
        assert "assessment.completed" in types
    finally:
        os.environ.pop("WEBSEC_CC_ALLOW_LIVE_SCAN", None)
        clear_live_policy_cache()


def test_event_replay_from_since_seq_and_dedup_keys():
    c = _client()
    created = c.post(
        "/api/research/command-center/live/sessions",
        json={"target_url": "http://127.0.0.1:3000", "user_approval_ref": "TEST-SEQ"},
    )
    sid = created.json()["session"]["session_id"]
    c.post(
        f"/api/research/command-center/live/sessions/{sid}/authorize",
        json={"use_default_lab_template": True, "allow_real_scanner_execution": False},
    )
    c.post(
        f"/api/research/command-center/live/sessions/{sid}/start",
        json={"seed_decision": _seed_nmap(sid)},
    )
    all_ev = c.get(f"/api/research/command-center/live/sessions/{sid}/events").json()["events"]
    assert len(all_ev) >= 2
    mid = all_ev[1]["seq"]
    part = c.get(
        f"/api/research/command-center/live/sessions/{sid}/events",
        params={"since_seq": mid},
    ).json()["events"]
    assert all(e["seq"] > mid for e in part)
    ids = [e["event_id"] for e in all_ev]
    assert len(ids) == len(set(ids))


def test_cancel_session():
    c = _client()
    created = c.post(
        "/api/research/command-center/live/sessions",
        json={"target_url": "http://127.0.0.1:3000", "user_approval_ref": "TEST-CANCEL"},
    )
    sid = created.json()["session"]["session_id"]
    cancelled = c.post(f"/api/research/command-center/live/sessions/{sid}/cancel")
    assert cancelled.status_code == 200
    assert cancelled.json()["session"]["status"] == "CANCELLED"


def test_session_isolation():
    c = _client()
    a = c.post(
        "/api/research/command-center/live/sessions",
        json={"target_url": "http://127.0.0.1:3000", "user_approval_ref": "REF-A"},
    ).json()["session"]["session_id"]
    b = c.post(
        "/api/research/command-center/live/sessions",
        json={"target_url": "http://127.0.0.1:3000", "user_approval_ref": "REF-B"},
    ).json()["session"]["session_id"]
    assert a != b
    c.post(f"/api/research/command-center/live/sessions/{a}/start", json={})
    ea = c.get(f"/api/research/command-center/live/sessions/{a}/events").json()["events"]
    eb = c.get(f"/api/research/command-center/live/sessions/{b}/events").json()["events"]
    assert ea and not eb


def test_recorded_and_live_modes_separated_in_status():
    c = _client()
    st = c.get("/api/research/command-center/status").json()
    assert st["sse"]["mode"] == "dual_recorded_and_live"
    assert "recorded_replay" in st["sse"]
    assert "live_session" in st["sse"]
    assert st["live_authorization"]["live_session_authorized"] in {True, False}
    # Historical pilot auth must not imply live
    assert st["authorization"]["live_session_authorized"] is False


def test_gates_endpoint():
    from src.web.command_center.live_policy import clear_live_policy_cache

    os.environ.pop("WEBSEC_CC_ALLOW_LIVE_SCAN", None)
    os.environ.pop("WEBSEC_CC_ALLOW_LIVE_INFER", None)
    clear_live_policy_cache()
    c = _client()
    g = c.get("/api/research/command-center/live/gates").json()
    assert g["live_scan_gate_open"] is True
    assert g["live_infer_gate_open"] is False
    assert g["policy"]["authorization_required"] is True
