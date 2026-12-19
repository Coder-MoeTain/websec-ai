"""Phase 10 freeze — stress/regression: STOP/ABSTAIN/budget/cancel/CAS/OOS/intrusive."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from research.autonomous_execution_v1.validate import validate_autonomous_proposal
from research.phase8_agent_v1.auth_controller import ExecutionBudget
from research.phase8_agent_v1.autonomous_termination import evaluate_termination
from research.phase8_agent_v1.model_planner_adapter import FrozenModelPlannerAdapter
from research.phase8_agent_v1.unified_orchestrator import UnifiedAgentOrchestrator
from research.phase8_agent_v1.unified_runtime import run_unified_autonomous_runtime


@pytest.fixture(autouse=True)
def _gates_closed(monkeypatch):
    for k in (
        "WEBSEC_MILESTONE_B_INFER",
        "WEBSEC_MILESTONE_A_LIVE",
        "WEBSEC_CC_ALLOW_LIVE_SCAN",
        "WEBSEC_CC_ALLOW_LIVE_INFER",
    ):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("WEBSEC_SKIP_ADAPTER_HASH", "1")


def test_stop_terminates_without_extra_tools(tmp_path: Path):
    planner = FrozenModelPlannerAdapter(
        enable_inference=False,
        injected_model_response=json.dumps(
            {"action": "STOP", "rationale": "coverage enough"}
        ),
        skip_adapter_hash=True,
    )
    pack = run_unified_autonomous_runtime(
        objective="stop stress",
        operator_id="op_freeze",
        out_dir=tmp_path,
        dry_run=True,
        max_iterations=4,
        model_planner=planner,
        plan=["nmap_scan", "zap_passive_or_active", "nuclei_scan"],
    )
    assert pack["ooda"]["stop_reason"] in {"model_stop", "STOP"}
    assert pack["honesty"]["any_finding_confirmed"] is False


def test_abstain_with_remaining_tools_uses_fallback(tmp_path: Path):
    """ABSTAIN must not strand remaining authorized lab tools empty-handed."""
    planner = FrozenModelPlannerAdapter(
        enable_inference=False,
        injected_model_response=json.dumps(
            {"action": "ABSTAIN", "rationale": "uncertain"}
        ),
        skip_adapter_hash=True,
    )
    orch = UnifiedAgentOrchestrator(
        operator_id="op",
        objective="abstain stress",
        dry_run=True,
        enable_model_inference=False,
        model_planner=planner,
        plan=["nmap_scan", "zap_passive_or_active"],
        approved_tool_ids=["nmap_scan", "zap_passive_or_active"],
        budget=ExecutionBudget(max_iterations=4, max_tool_calls=8),
    )
    result = orch.run_autonomous()
    # Fallback should have proposed at least one tool despite ABSTAIN
    attrs = [
        p.attribution
        for p in orch.proposals
    ]
    assert "DETERMINISTIC_FALLBACK" in attrs or len(result["ooda"].get("completed_tools") or []) >= 1


def test_iteration_budget_exhaustion(tmp_path: Path):
    pack = run_unified_autonomous_runtime(
        objective="budget",
        operator_id="op",
        out_dir=tmp_path,
        dry_run=True,
        max_iterations=1,
        plan=["nmap_scan", "zap_passive_or_active", "nuclei_scan"],
    )
    assert pack["ooda"]["n_steps"] <= 1
    # Must stop without opening gates
    assert pack["honesty"]["gpu_inference"] is False


def test_cas_failure_without_evidence_stops():
    term = evaluate_termination(
        completed_tools=[],
        failed=[{"tool_id": "nmap_scan", "error": "evidence_persistence_failed"}],
        evidence=[],
        plan=["nmap_scan"],
        iterations_used=1,
        max_iterations=6,
        cancelled=False,
        blocked=False,
        cas_failures=1,
    )
    assert term["should_stop"] is True
    assert term["reason"] == "cas_persistence_failed_without_evidence"


def test_oos_target_denied_on_authorize():
    orch = UnifiedAgentOrchestrator(
        operator_id="op",
        objective="oos",
        target_url="http://127.0.0.1:3000",
        dry_run=True,
    )
    planned = orch.propose_operator_selected(
        "zap_passive_or_active",
        arguments={"target_url": "http://evil.example", "mode": "passive"},
    )
    authz = orch.authorize_proposal(planned["proposal"]["proposal_id"])
    assert authz["ok"] is False
    assert authz["gate"]["error"] == "target_out_of_scope"


def test_intrusive_nuclei_templates_rejected():
    v = validate_autonomous_proposal(
        tool_id="nuclei_scan",
        arguments={
            "target": "http://127.0.0.1:3000",
            "templates": ["http/vulnerabilities/exploit-rce"],
        },
    )
    assert v["ok"] is False
    assert any("intrusive" in r for r in (v.get("reasons") or []))


def test_model_cannot_issue_authorization():
    from research.phase8_agent_v1.auth_controller import AuthorizationExecutionController

    with pytest.raises(ValueError, match="llm_cannot_issue"):
        AuthorizationExecutionController.create(
            operator_id="x",
            issuer="llm",
        )
    with pytest.raises(ValueError, match="llm_cannot_issue"):
        AuthorizationExecutionController.create(
            operator_id="x",
            issuer="model",
        )


def test_cancel_mid_session_blocks(tmp_path: Path):
    orch = UnifiedAgentOrchestrator(
        operator_id="op",
        objective="cancel mid",
        dry_run=True,
        budget=ExecutionBudget(max_iterations=6, max_tool_calls=12),
    )
    # Cancel before run
    orch.auth.cancel("operator_cancel")
    out = orch.run_autonomous()
    assert out["ooda"]["stop_reason"] == "cancelled"
    assert out["ooda"]["blocked"] is True


def test_auth_iteration_allows_exact_budget():
    """Off-by-one fix: max_iterations cycles must be authorizable."""
    orch = UnifiedAgentOrchestrator(
        operator_id="op",
        objective="budget edge",
        dry_run=True,
        budget=ExecutionBudget(max_iterations=3, max_tool_calls=6),
    )
    orch.auth.record_iteration()
    orch.auth.record_iteration()
    orch.auth.record_iteration()  # iterations == 3
    gate = orch.auth.authorize_tool("echo_probe", dry_run=True)
    assert gate.get("allowed") is True
    orch.auth.record_iteration()  # iterations == 4 > 3
    gate2 = orch.auth.authorize_tool("echo_probe", dry_run=True)
    assert gate2.get("allowed") is False
    assert gate2.get("error") == "max_iterations_exceeded"


def test_analyze_tail_present_after_exec(tmp_path: Path):
    pack = run_unified_autonomous_runtime(
        objective="feedback loop",
        operator_id="op",
        out_dir=tmp_path,
        dry_run=True,
        max_iterations=3,
    )
    assert (pack.get("orchestrator") or {}).get("n_feedback", 0) >= 1
    assert any(
        s.get("stage") == "ANALYZE" for s in ((pack.get("ooda") or {}).get("stages") or [])
    )
