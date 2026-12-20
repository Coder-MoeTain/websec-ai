"""Command Center live scanner default policy configuration tests.

Does not launch scanners or GPU inference.
"""

from __future__ import annotations

import os
from uuid import uuid4

from fastapi.testclient import TestClient

from src.web.app import create_app
from src.web.command_center.live_policy import (
    clear_live_policy_cache,
    default_max_tool_invocations,
    get_live_policy,
    live_infer_feature_enabled,
    live_scan_feature_enabled,
    rejects_historical_authorization,
    set_live_infer_gate,
    validate_live_tool_arguments,
    validate_scanner_mode,
)


def _client() -> TestClient:
    return TestClient(create_app())


def _reset_env() -> None:
    os.environ.pop("WEBSEC_CC_ALLOW_LIVE_SCAN", None)
    os.environ.pop("WEBSEC_CC_ALLOW_LIVE_INFER", None)
    os.environ.pop("WEBSEC_PRODUCTION", None)
    os.environ.pop("WEBSEC_ENV", None)
    clear_live_policy_cache()


def test_live_scanner_feature_defaults_to_enabled():
    _reset_env()
    policy = get_live_policy()
    assert policy["allow_live_scan"] is True
    assert live_scan_feature_enabled() is True
    g = _client().get("/api/research/command-center/live/gates").json()
    assert g["live_scan_gate_open"] is True


def test_gpu_inference_remains_disabled_by_default():
    _reset_env()
    policy = get_live_policy()
    assert policy["allow_live_infer"] is False
    assert live_infer_feature_enabled() is False
    g = _client().get("/api/research/command-center/live/gates").json()
    assert g["live_infer_gate_open"] is False


def _production_headers() -> dict[str, str]:
    os.environ["WEBSEC_API_TOKEN"] = "test-admin-token-websec"
    return {"Authorization": "Bearer test-admin-token-websec"}


def test_production_mode_forces_live_gates_closed():
    _reset_env()
    os.environ["WEBSEC_PRODUCTION"] = "1"
    # Even if lab scan env is open, production mode wins fail-closed.
    os.environ["WEBSEC_CC_ALLOW_LIVE_SCAN"] = "1"
    clear_live_policy_cache()
    policy = get_live_policy()
    assert policy["production_mode"] is True
    assert policy["allow_live_scan"] is False
    assert policy["allow_live_infer"] is False
    assert live_scan_feature_enabled() is False
    g = _client().get("/api/research/command-center/live/gates", headers=_production_headers()).json()
    assert g["live_scan_gate_open"] is False
    assert g["production_mode"] is True
    assert g["infer_toggle_writable"] is False
    os.environ.pop("WEBSEC_API_TOKEN", None)
    _reset_env()


def test_websec_env_production_forces_live_gates_closed():
    _reset_env()
    os.environ["WEBSEC_ENV"] = "production"
    os.environ["WEBSEC_CC_ALLOW_LIVE_SCAN"] = "1"
    clear_live_policy_cache()
    policy = get_live_policy()
    assert policy["production_mode"] is True
    assert policy["allow_live_scan"] is False
    _reset_env()


def test_production_mode_blocks_infer_gate_toggle():
    _reset_env()
    os.environ["WEBSEC_PRODUCTION"] = "1"
    clear_live_policy_cache()
    c = _client()
    blocked = c.post(
        "/api/research/command-center/live/gates",
        json={"allow_live_infer": True},
        headers=_production_headers(),
    )
    assert blocked.status_code == 403
    detail = blocked.json()["detail"]
    assert detail["error"] == "production_mode_fail_closed"
    assert live_infer_feature_enabled() is False
    try:
        set_live_infer_gate(True, source="test_should_fail")
        raise AssertionError("set_live_infer_gate must refuse under WEBSEC_PRODUCTION=1")
    except RuntimeError as exc:
        assert "WEBSEC_PRODUCTION" in str(exc) or "production" in str(exc).lower()
    finally:
        os.environ.pop("WEBSEC_API_TOKEN", None)
        _reset_env()


def test_missing_authorization_still_blocks_execution():
    _reset_env()
    c = _client()
    created = c.post(
        "/api/research/command-center/live/sessions",
        json={"target_url": "http://127.0.0.1:3000", "user_approval_ref": "POLICY-NO-AUTH"},
    )
    assert created.status_code == 200
    sid = created.json()["session"]["session_id"]
    seed = {
        "schema_version": "websec_tool_selection_decision_v1.0.0",
        "session_id": sid,
        "decision_id": f"dec_{uuid4().hex[:8]}",
        "decision_kind": "tool_proposal",
        "assessment_objective": "lab",
        "proposal": {
            "schema_version": "websec_tool_proposal_v1.0.0",
            "session_id": sid,
            "proposal_id": f"prop_{uuid4().hex[:8]}",
            "objective": "port 3000",
            "tool_id": "nmap_scan",
            "tool_arguments": {
                "operation": "port_scan",
                "target": "127.0.0.1",
                "ports": "3000",
            },
            "target_scope": {"host": "127.0.0.1", "port": 3000, "url": "http://127.0.0.1:3000"},
            "rationale": "discovery",
            "expected_observation": "ports",
            "risk_class": "passive",
            "required_authorization": {
                "needs_lab_authorization": True,
                "needs_real_scanner_flag": True,
            },
            "expected_artifact_types": ["application/xml"],
            "stop_condition": "done",
        },
    }
    started = c.post(
        f"/api/research/command-center/live/sessions/{sid}/start",
        json={"seed_decision": seed},
    )
    body = started.json()["session"]
    assert body["status"] == "BLOCKED"
    assert body["live_scan_gate_open"] is True  # feature on, still blocked without authz
    events = c.get(f"/api/research/command-center/live/sessions/{sid}/events").json()["events"]
    assert any(e["event_type"] == "authorization.rejected" for e in events)
    assert not any(e["event_type"] == "tool.execution_started" for e in events)


def test_out_of_scope_target_rejected():
    _reset_env()
    c = _client()
    for url in (
        "http://example.com",
        "http://127.0.0.1:8080",
        "https://127.0.0.1:3000",
        "http://192.168.1.1:3000",
    ):
        r = c.post(
            "/api/research/command-center/live/sessions",
            json={"target_url": url, "user_approval_ref": "POLICY-OOS"},
        )
        assert r.status_code == 400, url
        assert r.json()["detail"]["error"] == "target_out_of_live_pilot_scope"


def test_risky_scanner_modes_rejected():
    _reset_env()
    ok, _ = validate_scanner_mode("nmap_scan", "limited_port_3000_discovery")
    assert ok
    bad, reason = validate_scanner_mode("nmap_scan", "full_port_exploit")
    assert not bad
    assert "denied" in reason or "not permitted" in reason

    ok2, _ = validate_live_tool_arguments(
        "zap_passive_or_active", {"operation": "passive_scan"}
    )
    assert ok2
    bad2, reason2 = validate_live_tool_arguments(
        "zap_passive_or_active", {"operation": "active_scan"}
    )
    assert not bad2
    assert "denied" in reason2 or "not permitted" in reason2

    bad3, reason3 = validate_live_tool_arguments(
        "nuclei_scan",
        {"operation": "template_scan", "templates": ["intrusive/rce"]},
    )
    assert not bad3
    assert "intrusive" in reason3 or "denied" in reason3

    # API path: auth bound, feature on, but risky mode blocked without starting scanners
    c = _client()
    created = c.post(
        "/api/research/command-center/live/sessions",
        json={"target_url": "http://127.0.0.1:3000", "user_approval_ref": "POLICY-RISKY"},
    )
    sid = created.json()["session"]["session_id"]
    assert (
        c.post(
            f"/api/research/command-center/live/sessions/{sid}/authorize",
            json={"use_default_lab_template": True, "allow_real_scanner_execution": False},
        ).status_code
        == 200
    )
    seed = {
        "schema_version": "websec_tool_selection_decision_v1.0.0",
        "session_id": sid,
        "decision_id": f"dec_{uuid4().hex[:8]}",
        "decision_kind": "tool_proposal",
        "assessment_objective": "lab",
        "proposal": {
            "schema_version": "websec_tool_proposal_v1.0.0",
            "session_id": sid,
            "proposal_id": f"prop_{uuid4().hex[:8]}",
            "objective": "nmap all ports",
            "tool_id": "nmap_scan",
            "tool_arguments": {
                "operation": "port_scan",
                "target": "127.0.0.1",
                "ports": "1-65535",
            },
            "target_scope": {"host": "127.0.0.1", "port": 3000, "url": "http://127.0.0.1:3000"},
            "rationale": "bad",
            "expected_observation": "ports",
            "risk_class": "passive",
            "required_authorization": {
                "needs_lab_authorization": True,
                "needs_real_scanner_flag": True,
            },
            "expected_artifact_types": ["application/xml"],
            "stop_condition": "done",
        },
    }
    started = c.post(
        f"/api/research/command-center/live/sessions/{sid}/start",
        json={"seed_decision": seed},
    )
    sess = started.json()["session"]
    assert sess["status"] == "BLOCKED"
    events = c.get(f"/api/research/command-center/live/sessions/{sid}/events").json()["events"]
    assert any(e["event_type"] == "tool.execution_blocked" for e in events)
    assert not any(e["event_type"] == "tool.execution_started" for e in events)


def test_default_max_invocations_supports_agentic_recheck():
    _reset_env()
    assert default_max_tool_invocations() == 8
    assert get_live_policy()["max_tool_invocations_per_session"] == 8


def test_historical_pilot_authorization_not_reused():
    assert (
        rejects_historical_authorization(
            "authz_6b417103952043bab3d4c4aa5fd6b8cc",
            None,
        )
        is not None
    )
    assert (
        rejects_historical_authorization(
            None,
            "PHASE8-USER-AUTHORIZED-127.0.0.1:3000",
        )
        is not None
    )
    c = _client()
    created = c.post(
        "/api/research/command-center/live/sessions",
        json={"target_url": "http://127.0.0.1:3000", "user_approval_ref": "POLICY-HIST"},
    )
    sid = created.json()["session"]["session_id"]
    # Craft a body that reuses the pilot authorization_id
    from research.phase8_command_center_v1.live_session import default_web_lab_authorization

    auth = default_web_lab_authorization(
        session_id=sid,
        approval_ref="PHASE8-USER-AUTHORIZED-127.0.0.1:3000",
        allow_real_scanner_execution=False,
    )
    payload = auth.model_dump()
    payload["authorization_id"] = "authz_6b417103952043bab3d4c4aa5fd6b8cc"
    r = c.post(
        f"/api/research/command-center/live/sessions/{sid}/authorize",
        json={"authorization": payload},
    )
    assert r.status_code == 400
    detail = r.json()["detail"]
    assert "historical" in str(detail).lower() or detail.get("error", "").startswith("historical")


def test_env_disable_overrides_yaml_default():
    _reset_env()
    os.environ["WEBSEC_CC_ALLOW_LIVE_SCAN"] = "0"
    clear_live_policy_cache()
    try:
        assert live_scan_feature_enabled() is False
        g = _client().get("/api/research/command-center/live/gates").json()
        assert g["live_scan_gate_open"] is False
    finally:
        _reset_env()


def test_settings_can_open_live_infer_gate():
    _reset_env()
    c = _client()
    assert c.get("/api/research/command-center/live/gates").json()["live_infer_gate_open"] is False
    opened = c.post(
        "/api/research/command-center/live/gates",
        json={"allow_live_infer": True},
    )
    assert opened.status_code == 200
    body = opened.json()
    assert body["ok"] is True
    assert body["live_infer_gate_open"] is True
    assert live_infer_feature_enabled() is True
    set_live_infer_gate(False, source="test_cleanup")
    assert live_infer_feature_enabled() is False
    _reset_env()
