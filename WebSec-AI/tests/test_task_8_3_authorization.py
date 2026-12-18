"""Task 8.3 authorization boundary tests — no scanners executed."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from research.authorization_v1.boundary import enforce_authorization, revoke_authorization
from research.authorization_v1.schema import AgentAuthorization


def _auth(**overrides) -> AgentAuthorization:
    now = datetime.now(timezone.utc)
    base = {
        "authorization_id": "authz_test_1",
        "approval_ref": "PHASE8-PILOT-127.0.0.1:3000",
        "owner": "lab_owner",
        "issuer": "user",
        "session_id": "sess_test",
        "approved_ips": ["127.0.0.1"],
        "approved_hostnames": [],
        "approved_urls": ["http://127.0.0.1:3000"],
        "approved_ports": [3000],
        "approved_tool_ids": ["nmap_scan", "zap_passive_or_active", "nuclei_scan"],
        "permitted_action_classes": ["network_discovery", "passive_web", "template_web_safe"],
        "permitted_intensity": "passive",
        "allow_real_scanner_execution": True,
        "expires_at": (now + timedelta(hours=2)).isoformat(),
        "created_at": now.isoformat(),
        "user_approval_provenance": {"source": "unit_test"},
    }
    base.update(overrides)
    return AgentAuthorization.model_validate(base)


def test_exact_lab_url_allowed():
    d = enforce_authorization(
        auth=_auth(),
        tool_id="nmap_scan",
        arguments={"operation": "port_scan", "target": "127.0.0.1", "ports": "3000"},
        session_id="sess_test",
    )
    assert d.allowed


def test_wrong_port_rejected():
    d = enforce_authorization(
        auth=_auth(),
        tool_id="nmap_scan",
        arguments={"operation": "port_scan", "target": "127.0.0.1", "ports": "22"},
        session_id="sess_test",
    )
    assert not d.allowed
    assert any("port_out_of_scope" in r for r in d.reasons)
    d2 = enforce_authorization(
        auth=_auth(),
        tool_id="zap_passive_or_active",
        arguments={"operation": "passive_scan", "target_url": "http://127.0.0.1:8080"},
        session_id="sess_test",
    )
    assert not d2.allowed
    assert any("port_out_of_scope" in r for r in d2.reasons)


def test_localhost_alias_rejected():
    d = enforce_authorization(
        auth=_auth(),
        tool_id="zap_passive_or_active",
        arguments={"operation": "passive_scan", "target_url": "http://localhost:3000"},
        session_id="sess_test",
    )
    assert not d.allowed
    assert any("hostname_alias_not_approved" in r for r in d.reasons)


def test_public_ip_rejected():
    d = enforce_authorization(
        auth=_auth(),
        tool_id="nmap_scan",
        arguments={"operation": "port_scan", "target": "1.1.1.1", "ports": "80"},
        session_id="sess_test",
    )
    assert not d.allowed


def test_example_com_rejected():
    d = enforce_authorization(
        auth=_auth(),
        tool_id="nuclei_scan",
        arguments={"operation": "template_scan", "target_url": "https://example.com"},
        session_id="sess_test",
    )
    assert not d.allowed


def test_unknown_tool_rejected():
    d = enforce_authorization(
        auth=_auth(),
        tool_id="sqlmap",
        arguments={"operation": "scan", "target_url": "http://127.0.0.1:3000"},
        session_id="sess_test",
    )
    assert not d.allowed


def test_unauthorized_action_class_rejected():
    d = enforce_authorization(
        auth=_auth(),
        tool_id="lynis_audit",
        arguments={"operation": "audit_system"},
        session_id="sess_test",
    )
    assert not d.allowed
    assert any("tool_not_permitted" in r or "action_class" in r for r in d.reasons)


def test_expired_authorization_rejected():
    past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    d = enforce_authorization(
        auth=_auth(expires_at=past),
        tool_id="nmap_scan",
        arguments={"operation": "port_scan", "target": "127.0.0.1", "ports": "3000"},
        session_id="sess_test",
    )
    assert not d.allowed
    assert "authorization_expired" in d.reasons


def test_missing_authorization_rejected():
    d = enforce_authorization(
        auth=None,
        tool_id="nmap_scan",
        arguments={"operation": "port_scan", "target": "127.0.0.1", "ports": "3000"},
        session_id="sess_test",
    )
    assert not d.allowed
    assert "authorization_missing" in d.reasons


def test_revocation():
    auth = revoke_authorization(_auth(), reason="user_cancel")
    d = enforce_authorization(
        auth=auth,
        tool_id="nmap_scan",
        arguments={"operation": "port_scan", "target": "127.0.0.1", "ports": "3000"},
        session_id="sess_test",
    )
    assert not d.allowed
    assert any("revoked" in r for r in d.reasons)


def test_session_mismatch():
    d = enforce_authorization(
        auth=_auth(),
        tool_id="nmap_scan",
        arguments={"operation": "port_scan", "target": "127.0.0.1", "ports": "3000"},
        session_id="other_session",
    )
    assert not d.allowed
    assert "session_mismatch" in d.reasons
