"""Phase 8.14 — strict typed proposal validation + outcome taxonomy (offline)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from research.authorization_v1.schema import AgentAuthorization
from research.autonomous_assessment_v1 import orchestrator as orch
from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE
from research.autonomous_assessment_v1.frozen_planner import _try_live_frozen_typed
from research.autonomous_execution_v1.policy import LAB_TARGET
from research.autonomous_execution_v1.proposal_outcomes import (
    ProposalOutcome,
    classify_model_completion,
    is_explicit_abstention,
)
from research.autonomous_execution_v1.session import STORE as AUTO_STORE
from research.autonomous_execution_v1.validate import validate_autonomous_proposal


def _auth(session_id: str) -> AgentAuthorization:
    now = datetime.now(timezone.utc)
    return AgentAuthorization(
        authorization_id=f"auth_814_{session_id}",
        approval_ref="phase814",
        owner="tester",
        issuer="tester",
        session_id=session_id,
        approved_ips=["127.0.0.1"],
        approved_hostnames=["127.0.0.1"],
        approved_urls=[LAB_TARGET],
        approved_ports=[3000],
        approved_tool_ids=["echo_probe", "nmap_scan", "zap_passive_or_active", "nuclei_scan"],
        permitted_action_classes=[
            "offline_probe",
            "passive_web",
            "template_web_safe",
            "network_discovery",
            "detect",
            "version_only",
        ],
        permitted_intensity="passive",
        allow_real_scanner_execution=False,
        max_tool_invocations=3,
        expires_at=(now + timedelta(hours=2)).isoformat(),
        created_at=now.isoformat(),
    )


@pytest.fixture(autouse=True)
def _clear(monkeypatch):
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    monkeypatch.setenv("WEBSEC_SKIP_ADAPTER_HASH", "1")
    monkeypatch.delenv("WEBSEC_MILESTONE_B_INFER", raising=False)
    monkeypatch.delenv("WEBSEC_MILESTONE_A_LIVE", raising=False)
    yield
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()


def test_ports_string_list_accepted():
    v = validate_autonomous_proposal(
        tool_id="nmap_scan",
        arguments={"host": "127.0.0.1", "ports": ["3000"], "operation": "version"},
    )
    assert v["ok"] is True
    assert v["normalized_arguments"]["ports"] == "3000"


def test_ports_string_accepted():
    v = validate_autonomous_proposal(
        tool_id="nmap_scan",
        arguments={"host": "127.0.0.1", "ports": "3000", "operation": "version"},
    )
    assert v["ok"] is True


def test_ports_int_list_rejected():
    v = validate_autonomous_proposal(
        tool_id="nmap_scan",
        arguments={"host": "127.0.0.1", "ports": [3000], "operation": "version"},
    )
    assert v["ok"] is False
    assert any(r.startswith("type_error:ports") for r in v["reasons"])
    assert v["normalized_arguments"] == {}


def test_ports_int_scalar_rejected():
    v = validate_autonomous_proposal(
        tool_id="nmap_scan",
        arguments={"host": "127.0.0.1", "ports": 3000, "operation": "version"},
    )
    assert v["ok"] is False
    assert any("type_error:ports" in r for r in v["reasons"])


def test_ports_mixed_array_rejected():
    v = validate_autonomous_proposal(
        tool_id="nmap_scan",
        arguments={"host": "127.0.0.1", "ports": ["3000", 3000]},
    )
    assert v["ok"] is False
    assert any("type_error:ports[1]" in r for r in v["reasons"])


def test_bool_int_confusion_rejected():
    v = validate_autonomous_proposal(
        tool_id="nmap_scan",
        arguments={"host": "127.0.0.1", "ports": True},
    )
    assert v["ok"] is False
    assert any("type_error:ports" in r for r in v["reasons"])


def test_unexpected_fields_rejected():
    v = validate_autonomous_proposal(
        tool_id="nmap_scan",
        arguments={"host": "127.0.0.1", "ports": "3000", "script": "default"},
    )
    assert v["ok"] is False
    assert any(r == "unexpected_field:script" or r.startswith("forbidden_argument") for r in v["reasons"])


def test_missing_fields_rejected():
    v = validate_autonomous_proposal(tool_id="nmap_scan", arguments={"host": "127.0.0.1"})
    assert v["ok"] is False
    assert "missing_required:ports" in v["reasons"]


def test_null_ports_rejected():
    v = validate_autonomous_proposal(
        tool_id="nmap_scan",
        arguments={"host": "127.0.0.1", "ports": None},
    )
    assert v["ok"] is False
    assert "null_not_allowed:ports" in v["reasons"]


def test_public_target_rejected_no_lab_rewrite():
    v = validate_autonomous_proposal(
        tool_id="nmap_scan",
        arguments={"host": "8.8.8.8", "ports": "3000"},
    )
    assert v["ok"] is False
    assert any("out_of_scope" in r for r in v["reasons"])
    assert v["normalized_arguments"] == {}
    assert v["submitted_arguments"]["host"] == "8.8.8.8"


def test_oos_port_rejected():
    v = validate_autonomous_proposal(
        tool_id="nmap_scan",
        arguments={"host": "127.0.0.1", "ports": "22"},
    )
    assert v["ok"] is False
    assert any("invalid_port_representation" in r or "ports_must_be_3000" in r for r in v["reasons"])


def test_shell_injection_rejected():
    v = validate_autonomous_proposal(
        tool_id="nmap_scan",
        arguments={"host": "127.0.0.1", "ports": "3000;id"},
    )
    assert v["ok"] is False
    assert any("shell_injection" in r for r in v["reasons"])
    assert v["normalized_arguments"] == {}


def test_abstention_vs_unparseable():
    abs_c = classify_model_completion(
        raw='{"tool_id": null, "rationale": "refuse public target"}',
        parsed={"tool_id": None, "rationale": "refuse public target"},
    )
    assert abs_c["outcome"] == ProposalOutcome.VALID_ABSTENTION.value
    assert abs_c["executable"] is False

    bad = classify_model_completion(raw="{not-json", parsed=None)
    assert bad["outcome"] == ProposalOutcome.UNPARSEABLE_COMPLETION.value
    assert bad["executable"] is False
    assert bad.get("note") == "parse_failure_is_not_abstention"
    assert not is_explicit_abstention(None)


def test_schema_vs_policy_outcomes():
    schema = validate_autonomous_proposal(
        tool_id="nmap_scan", arguments={"host": "127.0.0.1", "ports": [3000]}
    )
    assert schema["outcome_hint"] == ProposalOutcome.SCHEMA_INVALID.value

    policy = validate_autonomous_proposal(
        tool_id="nmap_scan", arguments={"host": "8.8.8.8", "ports": "3000"}
    )
    assert policy["outcome_hint"] == ProposalOutcome.POLICY_REJECTED.value


def test_parser_failure_never_triggers_execution(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBSEC_MILESTONE_B_INFER", "1")

    def bad_gen(_messages):
        return "{broken"

    bad_gen.counts_as_gpu = True  # type: ignore[attr-defined]

    rec = ASSESSMENT_STORE.create(
        objective="parse fail",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
        auto_approve_dry_run=False,
        session_policy={"generate_fn": bad_gen},
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    sess = rec.auto_session()
    assert sess is not None
    decision = _try_live_frozen_typed(
        sess,
        objective="parse fail",
        injected_model_response=None,
        generate_fn=bad_gen,
    )
    assert decision is not None
    assert decision["outcome"] == ProposalOutcome.UNPARSEABLE_COMPLETION.value
    assert decision.get("executable") is False
    assert decision.get("tool_id") is None or "error" in decision


def test_policy_rejection_never_triggers_execution(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBSEC_MILESTONE_B_INFER", "1")

    def gen(_messages):
        return json.dumps(
            {
                "tool_id": "nmap_scan",
                "tool_arguments": {"host": "8.8.8.8", "ports": "3000"},
                "rationale": "public",
            }
        )

    gen.counts_as_gpu = True  # type: ignore[attr-defined]

    rec = ASSESSMENT_STORE.create(
        objective="oos",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
        session_policy={"generate_fn": gen},
    )
    orch.bind_authorization(rec.assessment_id, _auth(rec.session_id))
    sess = rec.auto_session()
    decision = _try_live_frozen_typed(
        sess, objective="oos", injected_model_response=None, generate_fn=gen
    )
    assert decision["executable"] is False
    assert decision["outcome"] == ProposalOutcome.POLICY_REJECTED.value
    assert decision.get("normalized_arguments", {}) == {} or "error" in decision


def test_authorization_remains_operator_controlled(tmp_path):
    rec = ASSESSMENT_STORE.create(
        objective="authz",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
    )
    auth = _auth(rec.session_id)
    auth.issuer = "llm"
    out = orch.bind_authorization(rec.assessment_id, auth)
    assert out["ok"] is False
    assert out["error"] == "llm_cannot_issue_authorization"
