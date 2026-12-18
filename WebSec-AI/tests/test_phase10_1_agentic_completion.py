"""Phase 10.1 — Agentic completion (termination, feedback, readiness). Offline only."""

from __future__ import annotations

from pathlib import Path

import pytest

from research.phase8_agent_v1.autonomous_termination import evaluate_termination
from research.phase8_agent_v1.autonomy_readiness import assess_agentic_autonomy_readiness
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


def test_termination_lab_coverage():
    term = evaluate_termination(
        completed_tools=["nmap_scan", "zap_passive_or_active", "nuclei_scan"],
        failed=[],
        evidence=[{"cas_persisted": True, "findings_hint": [{"type": "open_port"}]}],
        plan=["nmap_scan", "zap_passive_or_active", "nuclei_scan", "nikto_scan"],
        iterations_used=3,
        max_iterations=6,
        cancelled=False,
        blocked=False,
    )
    assert term["should_stop"] is True
    assert term["reason"] == "lab_web_coverage_sufficient"
    assert term["sufficient_evidence"] is True


def test_termination_model_abstain():
    term = evaluate_termination(
        completed_tools=["nmap_scan"],
        failed=[],
        evidence=[{"cas_persisted": True}],
        plan=["nmap_scan", "zap_passive_or_active"],
        iterations_used=1,
        max_iterations=6,
        cancelled=False,
        blocked=False,
        model_action="ABSTAIN",
    )
    assert term["should_stop"] is True
    assert term["reason"] == "model_abstain"


def test_analyze_tail_fed_into_runtime(tmp_path: Path):
    pack = run_unified_autonomous_runtime(
        objective="analyze feedback",
        operator_id="op",
        out_dir=tmp_path,
        dry_run=True,
        max_iterations=4,
    )
    orch = pack["orchestrator"]
    assert orch.get("n_feedback", 0) >= 1
    # analyze_tail exists on orchestrator object path via stages
    stages = (pack.get("ooda") or {}).get("stages") or []
    assert any(s.get("stage") == "ANALYZE" for s in stages)
    auto = pack["autonomy_status"]
    assert auto["offline_agentic_runtime_ready"] is True
    assert auto["genuinely_end_to_end_autonomous"] is False
    assert auto["bounded_session_autonomy"] is True
    assert auto["per_tool_manual_approval_required"] is False


def test_readiness_blocks_full_without_gates(tmp_path: Path):
    pack = run_unified_autonomous_runtime(
        objective="readiness",
        operator_id="op",
        out_dir=tmp_path,
        dry_run=True,
        max_iterations=2,
    )
    ready = pack["autonomy_readiness"]
    assert ready["offline_agentic_runtime_ready"] is True
    assert ready["full_agentic_lab_autonomy_ready"] is False
    assert ready["full_autonomy_blocked_until"] == "operator_approves_gpu_and_live_lab_pilot"
    assert (tmp_path / "APPROVAL_GATE_FULL_AGENTIC.md").is_file()


def test_assess_readiness_standalone():
    r = assess_agentic_autonomy_readiness(
        runtime_pack={
            "honesty": {"any_finding_confirmed": False, "strategy_b": False},
            "ooda": {"typed_proposals_used": True, "loop": "x"},
            "autonomy_status": {"genuinely_end_to_end_autonomous": False},
        }
    )
    assert r["offline_agentic_runtime_ready"] is True
    assert r["gates"]["WEBSEC_MILESTONE_B_INFER"] is False
