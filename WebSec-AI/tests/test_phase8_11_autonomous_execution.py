"""Phase 8.11 — bounded autonomous agent tests (DRY_RUN / mocked only)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from research.authorization_v1.schema import AgentAuthorization
from research.autonomous_execution_v1 import agent as auto_agent
from research.autonomous_execution_v1.policy import LAB_TARGET
from research.autonomous_execution_v1.session import STORE
from research.autonomous_execution_v1.validate import validate_autonomous_proposal


def _auth(session_id: str, *, allow_real: bool = False, tools: list[str] | None = None) -> AgentAuthorization:
    now = datetime.now(timezone.utc)
    return AgentAuthorization(
        authorization_id=f"auth_test_{session_id}",
        approval_ref="test_operator_approval",
        owner="tester",
        issuer="tester",
        session_id=session_id,
        approved_ips=["127.0.0.1"],
        approved_hostnames=["127.0.0.1"],
        approved_urls=[LAB_TARGET],
        approved_ports=[3000],
        approved_tool_ids=tools
        or [
            "echo_probe",
            "nmap_scan",
            "zap_passive_or_active",
            "nuclei_scan",
            "mock_scanner_fixture",
        ],
        permitted_action_classes=[
            "offline_probe",
            "passive_web",
            "template_web_safe",
            "network_discovery",
            "detect",
            "version_only",
        ],
        permitted_intensity="passive",
        allow_real_scanner_execution=allow_real,
        max_tool_invocations=3,
        expires_at=(now + timedelta(hours=2)).isoformat(),
        created_at=now.isoformat(),
    )


@pytest.fixture(autouse=True)
def _clear():
    STORE.clear()
    yield
    STORE.clear()


def test_dry_run_never_launches_subprocesses():
    sess = STORE.create(objective="lab dry run", operator_id="op", mode="DRY_RUN")
    auto_agent.bind_authorization(sess.session_id, _auth(sess.session_id))
    result = auto_agent.run_session(sess.session_id)
    assert result["scanners_executed"] is False
    assert result["gpu_inference"] is False
    s = STORE.get(sess.session_id)
    assert s is not None
    assert len(s.executions) >= 2  # multi-tool
    assert all(e.scanners_executed is False for e in s.executions)
    assert all(e.is_simulation for e in s.executions)
    assert all("[DRY_RUN_SIMULATION]" in e.stdout for e in s.executions)


def test_live_without_authorization_denied():
    sess = STORE.create(objective="no auth", operator_id="op", mode="DRY_RUN")
    # even dry run requires session authorization bound
    out = auto_agent.run_session(sess.session_id)
    assert out["ok"] is False
    assert out["error"] == "authorization_required"


def test_live_mode_blocked_in_this_task():
    sess = STORE.create(objective="live blocked", operator_id="op", mode="LIVE")
    auto_agent.bind_authorization(
        sess.session_id, _auth(sess.session_id, allow_real=True)
    )
    out = auto_agent.run_session(sess.session_id)
    assert out["ok"] is False
    assert out["error"] == "live_not_enabled_in_this_task"
    assert out["scanners_executed"] is False


def test_expired_authorization_denied_on_bind():
    sess = STORE.create(objective="expired", operator_id="op", mode="DRY_RUN")
    auth = _auth(sess.session_id)
    data = auth.model_dump()
    data["expires_at"] = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    out = auto_agent.bind_authorization(sess.session_id, data)
    assert out["ok"] is False


def test_llm_cannot_issue_authorization():
    sess = STORE.create(objective="llm", operator_id="op", mode="DRY_RUN")
    data = _auth(sess.session_id).model_dump()
    data["issuer"] = "llm"
    out = auto_agent.bind_authorization(sess.session_id, data)
    assert out["ok"] is False
    assert out["error"] == "llm_cannot_issue_authorization"


def test_out_of_scope_target_rejected():
    v = validate_autonomous_proposal(
        tool_id="zap_passive_or_active",
        arguments={"target_url": "https://evil.example", "mode": "passive"},
    )
    assert v["ok"] is False
    assert any("out_of_scope" in r for r in v["reasons"])


def test_unapproved_zap_active_rejected():
    v = validate_autonomous_proposal(
        tool_id="zap_passive_or_active",
        arguments={"target_url": LAB_TARGET, "mode": "active"},
    )
    assert v["ok"] is False


def test_sqlmap_blocked_from_autonomous():
    v = validate_autonomous_proposal(
        tool_id="sqlmap_scan",
        arguments={"target": LAB_TARGET},
    )
    assert v["ok"] is False


def test_invalid_shell_injection_rejected():
    v = validate_autonomous_proposal(
        tool_id="nmap_scan",
        arguments={"host": "127.0.0.1; rm -rf /", "ports": "3000"},
    )
    assert v["ok"] is False


def test_multi_tool_dry_run_after_auth():
    sess = STORE.create(objective="multi", operator_id="op", mode="DRY_RUN")
    auto_agent.bind_authorization(sess.session_id, _auth(sess.session_id))
    out = auto_agent.run_session(sess.session_id)
    assert out["ok"] is True
    s = STORE.get(sess.session_id)
    assert s is not None
    tools = [e.tool_id for e in s.executions]
    assert len(tools) >= 2
    assert len(set(tools)) >= 2


def test_duplicate_fingerprint_blocked():
    sess = STORE.create(objective="dup", operator_id="op", mode="DRY_RUN")
    auto_agent.bind_authorization(
        sess.session_id,
        _auth(sess.session_id, tools=["echo_probe"]),
    )
    # Force tiny budget and only echo — second identical would be blocked by fingerprint
    sess.budgets["max_tool_invocations"] = 3
    out = auto_agent.run_session(sess.session_id)
    s = STORE.get(sess.session_id)
    assert s is not None
    # Only one echo fingerprint allowed
    assert sum(1 for e in s.executions if e.tool_id == "echo_probe") <= 1


def test_invocation_budget_enforced():
    sess = STORE.create(objective="budget", operator_id="op", mode="DRY_RUN")
    sess.budgets["max_tool_invocations"] = 1
    auto_agent.bind_authorization(sess.session_id, _auth(sess.session_id))
    auto_agent.run_session(sess.session_id)
    s = STORE.get(sess.session_id)
    assert s is not None
    assert s.invocations_used <= 1


def test_cancellation_stops():
    sess = STORE.create(objective="cancel", operator_id="op", mode="DRY_RUN")
    auto_agent.bind_authorization(sess.session_id, _auth(sess.session_id))
    auto_agent.cancel(sess.session_id)
    out = auto_agent.run_session(sess.session_id)
    assert out["error"] == "cancelled"
    assert STORE.get(sess.session_id).status == "CANCELLED"


def test_confirmed_remains_human_only():
    sess = STORE.create(objective="confirm", operator_id="op", mode="DRY_RUN")
    auto_agent.bind_authorization(sess.session_id, _auth(sess.session_id))
    auto_agent.run_session(sess.session_id)
    s = STORE.get(sess.session_id)
    assert s is not None
    assert all(f.get("confirmed") is False for f in s.findings)
    assert s.assessment_report is not None
    assert s.assessment_report["confirmed_findings"] == []


def test_activity_events_recorded():
    sess = STORE.create(objective="events", operator_id="op", mode="DRY_RUN")
    auto_agent.bind_authorization(sess.session_id, _auth(sess.session_id))
    auto_agent.run_session(sess.session_id)
    s = STORE.get(sess.session_id)
    assert s is not None
    types = {e["event_type"] for e in s.events}
    for required in (
        "session.created",
        "authorization.bound",
        "agent.state_changed",
        "tool.proposed",
        "tool.execution_finished",
        "observation.captured",
        "session.completed",
    ):
        assert required in types


def test_artifacts_and_provenance_preserved():
    sess = STORE.create(objective="prov", operator_id="op", mode="DRY_RUN")
    auto_agent.bind_authorization(sess.session_id, _auth(sess.session_id))
    auto_agent.run_session(sess.session_id)
    s = STORE.get(sess.session_id)
    assert s is not None
    for e in s.executions:
        assert e.observation_id
        assert e.artifact_sha256
        assert len(e.artifact_sha256) == 64
        assert e.authorization_id
        assert e.started_at and e.finished_at
        assert e.proposal is not None
