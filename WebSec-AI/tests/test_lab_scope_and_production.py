"""Designated-lab containment and production fail-closed gates."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from research.authorization_v1.boundary import enforce_authorization
from research.authorization_v1.schema import AgentAuthorization
from research.lab_scope import (
    DESIGNATED_LAB_URL,
    authorization_targets_are_lab_only,
    enforce_designated_lab,
    target_in_designated_lab,
)
from research.phase8_command_center_v1.live_orchestrator import bind_authorization
from research.phase8_command_center_v1.live_session import STORE, default_web_lab_authorization
from research.tool_registry_v1.authorization import AuthorizationError, check_authorization
from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs
from research.tool_registry_v1.schemas import LabAuthorization
from src.web.app import create_app
from src.web.auth import create_session, principal_from_session, production_mode, reset_sessions
from src.web.command_center.live_policy import clear_live_policy_cache, get_live_policy


def _auth(**overrides) -> AgentAuthorization:
    now = datetime.now(timezone.utc)
    base = {
        "authorization_id": "authz_lab_scope",
        "approval_ref": "LAB-SCOPE-127.0.0.1:3000",
        "owner": "lab_owner",
        "issuer": "user",
        "session_id": "sess_lab_scope",
        "approved_ips": ["127.0.0.1"],
        "approved_hostnames": [],
        "approved_urls": [DESIGNATED_LAB_URL],
        "approved_ports": [3000],
        "approved_tool_ids": ["nmap_scan", "zap_passive_or_active", "nuclei_scan", "sqlmap_scan"],
        "permitted_action_classes": ["network_discovery", "passive_web", "template_web_safe"],
        "permitted_intensity": "passive",
        "allow_real_scanner_execution": True,
        "expires_at": (now + timedelta(hours=2)).isoformat(),
        "created_at": now.isoformat(),
        "user_approval_provenance": {"source": "unit_test"},
    }
    base.update(overrides)
    return AgentAuthorization.model_validate(base)


def test_designated_lab_accepts_exact_origin():
    assert target_in_designated_lab("http://127.0.0.1:3000")["ok"] is True
    assert target_in_designated_lab("127.0.0.1:3000")["ok"] is True


def test_designated_lab_rejects_public_and_alias_targets():
    assert target_in_designated_lab("8.8.8.8")["ok"] is False
    assert target_in_designated_lab("http://localhost:3000")["ok"] is False
    assert target_in_designated_lab("http://127.0.0.1:8080")["ok"] is False
    assert target_in_designated_lab("2130706433")["ok"] is False


def test_authorization_cannot_expand_beyond_designated_lab():
    auth = _auth(approved_ips=["8.8.8.8"], approved_urls=["http://8.8.8.8"], approved_ports=[80])
    scope = authorization_targets_are_lab_only(auth)
    assert scope["ok"] is False
    decision = enforce_authorization(
        auth=auth,
        tool_id="nmap_scan",
        arguments={"operation": "port_scan", "target": "8.8.8.8", "ports": "80"},
        session_id="sess_lab_scope",
    )
    assert decision.allowed is False


def test_sqlmap_denied_even_on_lab_target():
    decision = enforce_authorization(
        auth=_auth(),
        tool_id="sqlmap_scan",
        arguments={"operation": "detection_only", "target_url": DESIGNATED_LAB_URL, "url": DESIGNATED_LAB_URL},
        session_id="sess_lab_scope",
    )
    assert decision.allowed is False
    assert any("offensive_tool_denied" in reason for reason in decision.reasons)


def test_lab_nmap_still_allowed_under_lab_authorization():
    decision = enforce_authorization(
        auth=_auth(),
        tool_id="nmap_scan",
        arguments={"operation": "port_scan", "target": "127.0.0.1", "ports": "3000"},
        session_id="sess_lab_scope",
    )
    assert decision.allowed is True


def test_adapter_boundary_rejects_rfc_lab_ip_even_when_authorization_lists_it():
    spec = UnifiedToolRegistry(build_default_specs()).require("nmap_scan")
    auth = LabAuthorization(
        approval_ref="RFC-LAB",
        owner="tests",
        approved_tool_ids=["nmap_scan"],
        approved_ips=["203.0.113.10"],
        approved_ports=[80],
        permitted_intensity="low",
        allow_real_scanner_execution=True,
        max_timeout_seconds=5.0,
    )
    with pytest.raises(AuthorizationError) as exc:
        check_authorization(
            spec=spec,
            arguments={"operation": "port_scan", "target": "203.0.113.10", "ports": "80"},
            authorization=auth,
        )
    reason = str(exc.value)
    assert any(
        token in reason
        for token in ("designated_lab", "out_of_scope", "not_lab", "outside_lab", "outside_designated")
    )


def test_bind_authorization_rejects_non_lab_scope():
    sess = STORE.create(
        target_url=DESIGNATED_LAB_URL,
        objective="lab scope bind",
        user_approval_ref="LAB-SCOPE-BIND",
    )
    auth = default_web_lab_authorization(
        session_id=sess.session_id,
        approval_ref="LAB-SCOPE-BIND",
        target_url=DESIGNATED_LAB_URL,
        allow_real_scanner_execution=True,
    )
    expanded = auth.model_copy(update={"approved_ips": ["127.0.0.1", "1.1.1.1"]})
    result = bind_authorization(sess, expanded)
    assert result["ok"] is False
    assert result["error"] == "authorization_scope_outside_designated_lab"


def test_production_flag_unifies_websec_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("WEBSEC_PRODUCTION", raising=False)
    monkeypatch.setenv("WEBSEC_ENV", "production")
    assert production_mode() is True
    clear_live_policy_cache()
    assert get_live_policy()["allow_live_scan"] is False
    monkeypatch.delenv("WEBSEC_ENV", raising=False)
    clear_live_policy_cache()


def test_production_startup_and_api_require_tokens(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.delenv("WEBSEC_API_TOKEN", raising=False)
    monkeypatch.delenv("WEBSEC_API_TOKENS", raising=False)
    monkeypatch.setenv("WEBSEC_ENV", "production")
    monkeypatch.setenv("WEBSEC_SESSION_STORE", str(tmp_path / "sessions.json"))
    reset_sessions()
    app = create_app()
    with TestClient(app) as client:
        ready = client.get("/health/ready")
        assert ready.status_code == 503
        assert "auth" in ready.json()["failed_checks"]
        status = client.get("/api/status")
        assert status.status_code == 503


def test_sessions_persist_across_memory_reset(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    store = tmp_path / "sessions.json"
    monkeypatch.setenv("WEBSEC_API_TOKEN", "persist-token-websec-ai")
    monkeypatch.setenv("WEBSEC_SESSION_STORE", str(store))
    monkeypatch.delenv("WEBSEC_ENV", raising=False)
    monkeypatch.delenv("WEBSEC_PRODUCTION", raising=False)
    reset_sessions()
    issued = create_session("persist-token-websec-ai")
    assert issued is not None
    sid, _principal = issued
    assert store.is_file()
    reset_sessions()
    restored = principal_from_session(sid)
    assert restored is not None
    assert restored.role == "admin"
    reset_sessions()


def test_enforce_designated_lab_denies_sqlmap_and_ffuf():
    assert enforce_designated_lab(tool_id="sqlmap_scan", arguments={"target": DESIGNATED_LAB_URL})["ok"] is False
    assert enforce_designated_lab(tool_id="ffuf_scan", arguments={"target": DESIGNATED_LAB_URL})["ok"] is False
    assert enforce_designated_lab(
        tool_id="nmap_scan",
        arguments={"target": "127.0.0.1", "ports": "3000"},
    )["ok"] is True
