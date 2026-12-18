"""Phase 10.0 — Unified autonomous runtime (offline mocks only)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from research.phase8_agent_v1.model_planner_adapter import FrozenModelPlannerAdapter
from research.phase8_agent_v1.unified_orchestrator import (
    UnifiedAgentOrchestrator,
    classify_execution_kind,
)
from research.phase8_agent_v1.unified_runtime import (
    CANONICAL_ENTRY,
    run_unified_autonomous_runtime,
)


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


def test_runtime_initialization(tmp_path: Path):
    pack = run_unified_autonomous_runtime(
        objective="phase10 offline init",
        operator_id="op_phase10",
        out_dir=tmp_path,
        dry_run=True,
        max_iterations=3,
    )
    assert pack["canonical_entry"] == CANONICAL_ENTRY
    assert pack["dry_run"] is True
    assert pack["honesty"]["gpu_inference"] is False
    assert pack["honesty"]["any_finding_confirmed"] is False
    assert pack["autonomy_status"]["genuinely_end_to_end_autonomous"] is False
    assert pack["autonomy_status"]["partially_integrated"] is True
    events = [e.get("event_type") for e in pack["command_center_events"]["events"]]
    assert "agent.initialized" in events
    assert "assessment.completed" in events or "assessment.blocked" in events


def test_model_selected_vs_fallback_attribution(tmp_path: Path):
    # Inference off → DETERMINISTIC_FALLBACK (must not claim MODEL_SELECTED)
    pack = run_unified_autonomous_runtime(
        objective="fallback attribution",
        operator_id="op",
        out_dir=tmp_path / "fb",
        dry_run=True,
        max_iterations=2,
    )
    counts = (pack.get("ooda") or {}).get("attribution_counts") or {}
    assert counts.get("DETERMINISTIC_FALLBACK", 0) >= 1
    assert counts.get("MODEL_SELECTED", 0) == 0

    # Injected model response → MODEL_SELECTED
    injected = json.dumps(
        {
            "tool_id": "nmap_scan",
            "tool_arguments": {
                "operation": "port_scan",
                "target": "127.0.0.1",
                "ports": "3000",
            },
            "rationale": "inject select nmap",
        }
    )
    planner = FrozenModelPlannerAdapter(
        enable_inference=False,
        injected_model_response=injected,
        skip_adapter_hash=True,
    )
    pack2 = run_unified_autonomous_runtime(
        objective="model selected attribution",
        operator_id="op",
        out_dir=tmp_path / "ms",
        dry_run=True,
        max_iterations=1,
        model_planner=planner,
    )
    props = (pack2.get("orchestrator") or {}).get("proposals") or []
    assert props
    assert props[0]["attribution"] == "MODEL_SELECTED"
    assert props[0]["attribution"] != "DETERMINISTIC_FALLBACK"


def test_operator_selected_not_ai(tmp_path: Path):
    orch = UnifiedAgentOrchestrator(
        operator_id="op",
        objective="operator path",
        dry_run=True,
        enable_model_inference=False,
    )
    out = orch.propose_operator_selected("echo_probe")
    assert out["ok"] is True
    assert out["proposal"]["attribution"] == "OPERATOR_SELECTED"


def test_typed_proposal_validation_rejects_auth_grant():
    planner = FrozenModelPlannerAdapter(
        enable_inference=False,
        injected_model_response=json.dumps(
            {
                "tool_id": "nmap_scan",
                "tool_arguments": {"operation": "port_scan"},
                "grant_authorization": True,
            }
        ),
        skip_adapter_hash=True,
    )
    d = planner.decide(
        objective="x",
        target_url="http://127.0.0.1:3000",
        completed_tools=[],
        remaining_tools=["nmap_scan"],
        approved_tool_ids=["nmap_scan"],
        fallback_tool_id="nmap_scan",
    )
    # Schema invalid → fallback, never MODEL_SELECTED with grant
    assert d["attribution"] == "DETERMINISTIC_FALLBACK"


def test_session_authorization_and_out_of_scope():
    orch = UnifiedAgentOrchestrator(
        operator_id="op",
        objective="scope",
        target_url="http://127.0.0.1:3000",
        dry_run=True,
    )
    planned = orch.propose_operator_selected(
        "nmap_scan",
        arguments={"operation": "port_scan", "target": "evil.example", "ports": "3000"},
    )
    assert planned["ok"] is True
    authz = orch.authorize_proposal(planned["proposal"]["proposal_id"])
    assert authz["ok"] is False
    assert authz["gate"]["error"] == "target_out_of_scope"


def test_multi_step_ooda_and_evidence_feedback(tmp_path: Path):
    pack = run_unified_autonomous_runtime(
        objective="multi-step",
        operator_id="op",
        out_dir=tmp_path,
        dry_run=True,
        max_iterations=4,
    )
    ooda = pack["ooda"]
    assert ooda["typed_proposals_used"] is True
    assert ooda["authorization_before_execution"] is True
    assert len(ooda.get("executions") or []) >= 1
    assert any(s.get("stage") == "ANALYZE" for s in (ooda.get("stages") or []))
    # Feedback list present for replanning
    assert (pack.get("orchestrator") or {}).get("n_feedback", 0) >= 1


def test_cancellation_blocks_subsequent(tmp_path: Path):
    orch = UnifiedAgentOrchestrator(
        operator_id="op",
        objective="cancel",
        dry_run=True,
        enable_model_inference=False,
    )
    orch.auth.cancel("test")
    result = orch.run_autonomous()
    assert result["ooda"]["blocked"] is True
    assert result["ooda"]["stop_reason"] == "cancelled"
    events = [e["event_type"] for e in orch.auth.state.events]
    assert "assessment.blocked" in events


def test_duplicate_execution_prevention():
    orch = UnifiedAgentOrchestrator(
        operator_id="op",
        objective="dup",
        dry_run=True,
    )
    orch.ooda.completed.append("nmap_scan")
    out = orch.propose_operator_selected("nmap_scan")
    assert out["ok"] is False
    assert out["error"] == "duplicate_execution_prevented"


def test_model_stop_action_not_fallback():
    planner = FrozenModelPlannerAdapter(
        enable_inference=False,
        injected_model_response=json.dumps(
            {"action": "STOP", "rationale": "sufficient evidence"}
        ),
        skip_adapter_hash=True,
    )
    d = planner.decide(
        objective="stop",
        target_url="http://127.0.0.1:3000",
        completed_tools=["nmap_scan"],
        remaining_tools=["zap_passive_or_active"],
        approved_tool_ids=["nmap_scan", "zap_passive_or_active"],
    )
    assert d["action"] == "STOP"
    assert d["attribution"] == "MODEL_SELECTED"
    assert d["executable"] is False


def test_execution_kind_offline_not_real():
    assert (
        classify_execution_kind({"is_simulation": True, "ok": True}, dry_run=True)
        == "OFFLINE_TOOL"
    )
    assert (
        classify_execution_kind({"scanners_executed": True, "ok": True}, dry_run=False)
        == "REAL_TOOL"
    )


def test_event_stream_provenance(tmp_path: Path):
    pack = run_unified_autonomous_runtime(
        objective="cc events",
        operator_id="op",
        out_dir=tmp_path,
        dry_run=True,
        max_iterations=2,
    )
    cc = pack["command_center_events"]
    assert cc["n_backend_originated"] > 0
    types = {e["event_type"] for e in cc["events"]}
    for required in {
        "agent.initialized",
        "model.decision",
        "proposal.created",
        "authorization.checked",
        "tool.execution_started",
        "tool.execution_completed",
    }:
        assert required in types
    # No synthetic success without executions
    assert all(e.get("synthetic_ui_only") is False for e in cc["events"])


def test_e2e_delegates_to_canonical(tmp_path: Path):
    from research.phase8_agent_v1.e2e_workflow import run_end_to_end_assessment

    pack = run_end_to_end_assessment(
        objective="delegate",
        operator_id="op",
        out_dir=tmp_path,
        dry_run=True,
        max_iterations=2,
    )
    assert (pack.get("wiring") or {}).get("phase10_entry") is True
    assert pack.get("phase10_runtime") is not None
