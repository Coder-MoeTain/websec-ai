"""Phase 9.2 — FROZEN model planner integration (DRY_RUN, no GPU)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from research.phase8_agent_v1.auth_controller import AuthorizationExecutionController
from research.phase8_agent_v1.integration_wiring import bind_assessment_record
from research.phase8_agent_v1.model_planner_adapter import (
    FrozenModelPlannerAdapter,
    validate_model_proposal_schema,
)
from research.phase8_agent_v1.tool_execution import ToolExecutionService
from research.phase8_agent_v1.unified_orchestrator import UnifiedAgentOrchestrator
from research.practical.task_6_23.paths import EXPECTED_ADAPTER_SHA256


@pytest.fixture(autouse=True)
def _offline_env(monkeypatch):
    monkeypatch.setenv("WEBSEC_SKIP_ADAPTER_HASH", "1")
    monkeypatch.delenv("WEBSEC_MILESTONE_B_INFER", raising=False)
    monkeypatch.delenv("WEBSEC_MILESTONE_A_LIVE", raising=False)
    monkeypatch.delenv("WEBSEC_CC_ALLOW_LIVE_INFER", raising=False)


def test_mocked_model_output_parsing_and_valid_proposal():
    raw = json.dumps(
        {
            "tool_id": "nmap_scan",
            "tool_arguments": {
                "operation": "port_scan",
                "target": "127.0.0.1",
                "ports": "80,443,3000",
            },
            "rationale": "discover lab ports",
        }
    )
    adapter = FrozenModelPlannerAdapter(
        enable_inference=False,
        injected_model_response=raw,
    )
    decision = adapter.decide(
        objective="lab scan",
        target_url="http://127.0.0.1:3000",
        completed_tools=[],
        remaining_tools=["nmap_scan", "zap_passive_or_active"],
        approved_tool_ids=["nmap_scan", "zap_passive_or_active", "nuclei_scan"],
        fallback_tool_id="nmap_scan",
    )
    assert decision["ok"] is True
    assert decision["executable"] is True
    assert decision["attribution"] in {"MODEL_SELECTED", "MODEL_PROPOSAL"}
    assert decision["schema_valid"] is True
    assert decision["tool_id"] == "nmap_scan"
    prov = decision["provenance"]
    assert prov["model_identity"]
    assert prov["adapter_sha256"] == EXPECTED_ADAPTER_SHA256
    assert prov["raw_output_ref"]
    assert prov["raw_output_sha256"]
    assert prov["latency_ms"] == 0.0
    assert "token_usage" in prov
    assert prov["cannot_grant_authorization"] is True
    assert prov["gpu_inference"] is False
    assert prov["inference_configuration"]["enabled"] is False


def test_invalid_proposal_falls_back_deterministically():
    raw = json.dumps(
        {
            "tool_id": 123,
            "authorization_id": "authz_evil",
            "grant_authorization": True,
            "tool_arguments": {"shell": "rm -rf /"},
        }
    )
    adapter = FrozenModelPlannerAdapter(
        enable_inference=False,
        injected_model_response=raw,
    )
    decision = adapter.decide(
        objective="lab",
        target_url="http://127.0.0.1:3000",
        completed_tools=[],
        remaining_tools=["nuclei_scan"],
        approved_tool_ids=["nuclei_scan"],
        fallback_tool_id="nuclei_scan",
    )
    assert decision["attribution"] == "DETERMINISTIC_FALLBACK"
    assert decision["tool_id"] == "nuclei_scan"
    assert decision["schema_valid"] is False
    assert decision["error"] == "schema_validation_failed"
    reasons = decision.get("schema_reasons") or []
    assert any("forbidden_authorization_field" in r for r in reasons)


def test_schema_rejects_auth_grant_fields():
    bad = validate_model_proposal_schema(
        {
            "tool_id": "echo_probe",
            "arguments": {"operation": "echo", "message": "x"},
            "issuer": "frozen",
            "allow_real_scanner_execution": True,
        },
        approved_tool_ids=["echo_probe"],
    )
    assert bad["ok"] is False
    assert any("forbidden_authorization_field" in r for r in bad["reasons"])


def test_authorization_remains_mandatory(tmp_path: Path):
    planner = FrozenModelPlannerAdapter(
        enable_inference=False,
        injected_model_response=json.dumps(
            {
                "tool_id": "echo_probe",
                "tool_arguments": {"operation": "echo", "message": "hi"},
                "rationale": "baseline",
            }
        ),
    )
    orch = UnifiedAgentOrchestrator(
        operator_id="op92",
        objective="auth gate",
        model_planner=planner,
        dry_run=True,
    )
    planned = orch.propose_next()
    assert planned["ok"] is True
    prop_id = planned["proposal"]["proposal_id"]
    # Execute without authorize must fail
    denied = orch.execute_proposal(prop_id)
    assert denied["ok"] is False
    assert denied["error"] == "proposal_not_authorized_yet"
    authz = orch.authorize_proposal(prop_id)
    assert authz["ok"] is True
    exe = orch.execute_proposal(prop_id)
    assert exe["ok"] is True
    assert exe["result"]["authorization_enforced"] is True


def test_model_unavailable_fallback_and_no_gpu():
    adapter = FrozenModelPlannerAdapter(enable_inference=False)
    assert adapter.enable_inference is False
    decision = adapter.decide(
        objective="offline",
        target_url="http://127.0.0.1:3000",
        completed_tools=[],
        remaining_tools=["lynis_audit"],
        approved_tool_ids=["lynis_audit"],
        fallback_tool_id="lynis_audit",
    )
    assert decision["attribution"] == "DETERMINISTIC_FALLBACK"
    assert decision["tool_id"] == "lynis_audit"
    assert decision["provenance"]["gpu_inference"] is False
    assert decision["provenance"]["raw_source"] == "inference_disabled"


def test_model_cannot_create_or_grant_authorization():
    with pytest.raises(ValueError, match="llm_cannot_issue"):
        AuthorizationExecutionController.create(operator_id="x", issuer="frozen")
    with pytest.raises(ValueError, match="llm_cannot_issue"):
        AuthorizationExecutionController.create(operator_id="x", issuer="model")
    ctl = AuthorizationExecutionController.create(operator_id="op", issuer="operator")
    rebound = ctl.rebind(issuer="llm")
    assert rebound["ok"] is False
    assert rebound["error"] == "llm_cannot_issue_authorization"


def test_cas_persistence_failure_not_fully_completed(tmp_path: Path):
    assessment = bind_assessment_record(
        objective="cas fail",
        operator_id="op92",
        obs_root=tmp_path / "obs",
        max_iterations=2,
    )
    auth = AuthorizationExecutionController.create(
        operator_id="op92",
        approved_tool_ids=["echo_probe"],
    )
    executor = ToolExecutionService(auth, assessment=assessment, require_prior_authorization=True)
    gate = auth.authorize_tool(
        "echo_probe",
        arguments={"operation": "echo", "message": "x"},
        dry_run=True,
    )
    assert gate["allowed"] is True

    def _boom(*_a, **_k):
        raise RuntimeError("cas_unavailable_for_test")

    with patch(
        "research.phase8_agent_v1.integration_wiring.dual_write_execution",
        side_effect=_boom,
    ):
        row = executor.execute(
            "echo_probe",
            arguments={"operation": "echo", "message": "x"},
            dry_run=True,
            authorization_gate=gate,
            proposal_id="prop_test",
        )
    assert row["tool_ran_ok"] is True
    assert row["ok"] is False
    assert row["evidence_persistence_failed"] is True
    assert row["partial_execution"] is True
    assert row["status"] == "EVIDENCE_PERSISTENCE_FAILED"
    assert row["recovery"]
    assert row["recovery"]["stdout_preserved"] is True
    assert any(
        e["event_type"] == "tool.evidence_persistence_failed" for e in auth.state.events
    )


def test_event_provenance_and_frozen_identity(tmp_path: Path):
    planner = FrozenModelPlannerAdapter(
        enable_inference=False,
        injected_model_response=json.dumps(
            {
                "tool_id": "nmap_scan",
                "tool_arguments": {
                    "operation": "port_scan",
                    "target": "127.0.0.1",
                    "ports": "3000",
                },
                "rationale": "lab",
            }
        ),
        raw_store_dir=tmp_path / "raw",
    )
    ident = planner.verify_adapter_identity()
    assert ident["ok"] is True
    assert ident["adapter_sha256"] == EXPECTED_ADAPTER_SHA256
    assert "FROZEN" in (ident["model_identity"] or "")

    orch = UnifiedAgentOrchestrator(
        operator_id="op92",
        objective="provenance",
        model_planner=planner,
        dry_run=True,
        budget=__import__(
            "research.phase8_agent_v1.auth_controller", fromlist=["ExecutionBudget"]
        ).ExecutionBudget(max_iterations=2, max_tool_calls=4),
    )
    result = orch.run_autonomous()
    assert result["ooda"]["model_planner_used"] is True
    assert result["ooda"]["model_inference_enabled"] is False
    assert result["model_decisions"]
    assert any(e["event_type"] == "model.decision" for e in orch.auth.state.events)
    md = next(e for e in orch.auth.state.events if e["event_type"] == "model.decision")
    payload = md["payload"]
    assert payload.get("model_identity")
    assert payload.get("adapter_sha256") == EXPECTED_ADAPTER_SHA256
    assert payload.get("cannot_grant_authorization") is True
    assert payload.get("gpu_inference") is False
    # Model Chat / CC live infer gate untouched
    import os

    assert os.environ.get("WEBSEC_CC_ALLOW_LIVE_INFER") in (None, "", "0", "false")
