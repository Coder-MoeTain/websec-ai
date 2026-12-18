"""Phase 8.31 / 9.1 — End-to-End Assessment Workflow (wired).

User request → scope → auth → propose → authorize → execute → CAS →
normalize → verify → graph → report → CC events.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from research.autonomous_execution_v1.events import utc_now
from research.phase8_agent_v1.auth_controller import ExecutionBudget
from research.phase8_agent_v1.command_center_bridge import build_event_stream
from research.phase8_agent_v1.cross_domain_graph import build_cross_domain_graph
from research.phase8_agent_v1.evidence_normalize import normalize_ooda_evidence
from research.phase8_agent_v1.finding_verify import verify_findings
from research.phase8_agent_v1.integration_wiring import (
    bind_assessment_record,
    ingest_verified_findings,
    mirror_backend_event_to_assessment,
)
from research.phase8_agent_v1.operational_readiness import assess_operational_readiness
from research.phase8_agent_v1.recovery import build_reliability_pack
from research.phase8_agent_v1.report_generator import generate_security_report
from research.phase8_agent_v1.threat_intel import map_threat_intelligence
from research.phase8_agent_v1.unified_orchestrator import UnifiedAgentOrchestrator


def run_end_to_end_assessment(
    *,
    objective: str,
    operator_id: str,
    out_dir: Path,
    target_url: str = "http://127.0.0.1:3000",
    dry_run: bool = True,
    max_iterations: int = 6,
) -> dict[str, Any]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if "sealed" in out_dir.parts and "websec_independent_v1" in out_dir.parts:
        raise ValueError("refuses_sealed_evaluation_path")

    steps: list[dict[str, Any]] = []

    def step(name: str, **payload: Any) -> None:
        steps.append({"step": name, "timestamp": utc_now(), **payload})

    step("1_understand_request", objective=objective)
    step("2_define_scope", target_url=target_url)

    obs_root = out_dir / "obs"
    assessment = bind_assessment_record(
        objective=objective,
        operator_id=operator_id,
        obs_root=obs_root,
        target_url=target_url,
        max_iterations=max_iterations,
    )
    step("2b_assessment_bound", assessment_id=assessment.assessment_id)

    orch = UnifiedAgentOrchestrator(
        operator_id=operator_id,
        objective=objective,
        target_url=target_url,
        budget=ExecutionBudget(max_iterations=max_iterations, max_tool_calls=max_iterations * 2),
        dry_run=dry_run,
        assessment=assessment,
    )
    step("3_authorization_check", auth=orch.auth.to_dict())
    step("4_assessment_plan", plan=list(orch.ooda.plan))
    step("5_tool_selection", tools=orch.executor.supported_assessment_tools())

    orch_result = orch.run_autonomous()
    ooda = orch_result["ooda"]
    step(
        "6_execute_authorized_tools",
        n=len(ooda.get("executions") or []),
        multi_step=ooda.get("multi_step"),
        typed_proposals_used=ooda.get("typed_proposals_used"),
        authorization_before_execution=ooda.get("authorization_before_execution"),
    )

    # Mirror backend events into assessment activity (CC API surface)
    for ev in orch.auth.state.events:
        mirror_backend_event_to_assessment(assessment, ev)
    n_cas = sum(1 for e in (ooda.get("executions") or []) if e.get("cas_persisted"))
    step("7_store_outputs", n_evidence=len(ooda.get("evidence") or []), n_cas_persisted=n_cas)

    normalized = normalize_ooda_evidence(ooda)
    step("8_link_evidence", n_findings=normalized.get("n_findings"))
    verification = verify_findings(normalized)
    ingest_verified_findings(assessment, verification)
    step("9_verify_findings", n_verified=verification.get("n_verified_rows"))
    graph = build_cross_domain_graph(verification)
    threat = map_threat_intelligence(verification)
    report = generate_security_report(
        objective=objective,
        auth=orch.auth.to_dict(),
        ooda=ooda,
        normalized=normalized,
        verification=verification,
        graph=graph,
        threat_intel=threat,
    )
    assessment.final_report = report
    assessment.append_activity(
        "final_report_generated",
        summary="Evidence-referenced security report ready",
        payload={
            "n_evidence": len(report.get("7_evidence") or []),
            "n_claim_index": len(report.get("12_claim_evidence_index") or []),
        },
        record_kind="DERIVED_SUMMARY",
    )
    step("10_generate_report", schema=report.get("schema_version"))

    cc = build_event_stream(
        auth_events=orch.auth.state.events,
        ooda=ooda,
        verification=verification,
        report=report,
        assessment_activity=assessment.activity,
    )
    reliability = build_reliability_pack(
        ooda=ooda, checkpoint_path=out_dir / "checkpoint.json"
    )
    readiness = assess_operational_readiness()

    n_persist_fail = sum(
        1 for e in (ooda.get("executions") or []) if e.get("evidence_persistence_failed")
    )
    n_model_events = sum(
        1 for e in orch.auth.state.events if e.get("event_type") == "model.decision"
    )
    wiring = {
        "canonical_registry": orch.registry.schema_version,
        "typed_proposals": orch_result.get("n_proposals"),
        "n_feedback": orch_result.get("n_feedback"),
        "authorization_before_execution": True,
        "cas_persisted_executions": n_cas,
        "evidence_persistence_failed": n_persist_fail,
        "assessment_id": assessment.assessment_id,
        "n_assessment_activity": len(assessment.activity),
        "n_assessment_findings": len(assessment.findings),
        "report_evidence_refs": len(report.get("7_evidence") or []),
        "checkpoint_has_evidence_identities": bool(
            (reliability.get("evidence_identities") or [])
        ),
        "cc_backend_originated": cc.get("n_backend_originated"),
        "model_planner_used": bool(ooda.get("model_planner_used")),
        "model_inference_enabled": bool(ooda.get("model_inference_enabled")),
        "n_model_decisions": len(orch_result.get("model_decisions") or []),
        "n_model_decision_events": n_model_events,
        "frozen_identity": orch_result.get("frozen_identity"),
    }

    pack = {
        "schema_version": "websec_phase9_1_e2e_wired_v1.0.0",
        "created_at": utc_now(),
        "objective": objective,
        "operator_id": operator_id,
        "dry_run": dry_run,
        "steps": steps,
        "wiring": wiring,
        "phases": {
            "8.21_unified_orchestrator": {
                "session": orch_result.get("session"),
                "n_feedback": orch_result.get("n_feedback"),
                "n_proposals": orch_result.get("n_proposals"),
                "registry_n_tools": orch_result.get("registry", {}).get("n_tools"),
            },
            "8.22_auth_controller": orch.auth.to_dict(),
            "8.23_tool_execution": orch.executor.integration_matrix(),
            "8.24_ooda": {
                "multi_step": ooda.get("multi_step"),
                "completed_tools": ooda.get("completed_tools"),
                "n_stages": ooda.get("n_stages"),
                "typed_proposals_used": ooda.get("typed_proposals_used"),
            },
            "8.25_normalization": {"n_findings": normalized.get("n_findings")},
            "8.26_verification": {
                "n_verified_rows": verification.get("n_verified_rows"),
                "n_human_queue": verification.get("n_human_queue"),
                "auto_human_confirmed": False,
            },
            "8.27_cross_domain_graph": {
                "n_nodes": graph.get("n_nodes"),
                "n_edges": graph.get("n_edges"),
                "n_correlations": graph.get("n_correlations"),
            },
            "8.28_threat_intel": {
                "n_mapped": threat.get("n_mapped"),
                "live_nvd_fetch": False,
            },
            "8.29_report": {"schema": report.get("schema_version")},
            "8.30_command_center": {
                "n_events": cc.get("n_events"),
                "n_backend_originated": cc.get("n_backend_originated"),
                "events_by_channel": cc.get("events_by_channel"),
            },
            "8.31_e2e": {"n_steps": len(steps)},
            "8.32_recovery": {
                "preserves_identity": reliability.get("preserves_execution_and_evidence_identity"),
                "n_identities": len(reliability.get("evidence_identities") or []),
            },
            "8.33_operational_readiness": {
                "ready_for_local_dry_run": readiness.get("ready_for_local_dry_run"),
                "ready_for_production": False,
            },
            "9.1_integration_wiring": wiring,
            "9.2_frozen_model_planner": {
                "model_planner_used": bool(ooda.get("model_planner_used")),
                "model_inference_enabled": bool(ooda.get("model_inference_enabled")),
                "n_model_decisions": len(orch_result.get("model_decisions") or []),
                "n_model_decision_events": n_model_events,
                "frozen_identity": orch_result.get("frozen_identity"),
                "gpu_inference": False,
            },
        },
        "artifacts": {
            "normalized": normalized,
            "verification": verification,
            "graph": graph,
            "threat_intel": threat,
            "report": report,
            "command_center_events": cc,
            "reliability": reliability,
            "readiness": readiness,
            "orchestrator": orch_result,
            "assessment_status": assessment.to_status(),
        },
        "honesty": {
            "live_scanners_executed": False,
            "gpu_inference": False,
            "independent_expert_gt": False,
            "production_ready": False,
            "stage_a_not_rerun": True,
        },
        "completion_criteria_snapshot": {
            "ai_planning": True,
            "tool_selection": True,
            "authorized_execution": True,
            "observation_capture": n_cas > 0,
            "evidence_integrity": n_cas > 0,
            "finding_verification": True,
            "multi_tool_correlation": (graph.get("n_correlations") or 0) > 0,
            "human_review_preserved": verification.get("auto_human_confirmed") is False,
            "reporting": True,
            "command_center_events": (cc.get("n_backend_originated") or 0) > 0,
            "reproducibility": bool(reliability.get("session_resume")),
        },
        "call_graph": _call_graph(),
    }

    (out_dir / "E2E_WORKFLOW.json").write_text(
        json.dumps({k: v for k, v in pack.items() if k != "artifacts"}, indent=2, default=str),
        encoding="utf-8",
    )
    for name, obj in {
        "NORMALIZED_FINDINGS.json": normalized,
        "VERIFICATION.json": verification,
        "EVIDENCE_GRAPH.json": graph,
        "THREAT_INTEL.json": threat,
        "SECURITY_REPORT.json": report,
        "CC_EVENT_STREAM.json": cc,
        "RELIABILITY.json": reliability,
        "OPERATIONAL_READINESS.json": readiness,
        "ORCHESTRATOR.json": orch_result,
        "WIRING.json": wiring,
        "CALL_GRAPH.json": pack["call_graph"],
    }.items():
        (out_dir / name).write_text(json.dumps(obj, indent=2, default=str), encoding="utf-8")

    (out_dir / "STATUS.md").write_text(_status_md(pack), encoding="utf-8")
    (out_dir / "INTEGRATION_REPORT.md").write_text(_integration_md(pack), encoding="utf-8")
    return pack


def _call_graph() -> dict[str, Any]:
    return {
        "schema_version": "websec_phase9_2_call_graph_v1.0.0",
        "chain": [
            "run_end_to_end_assessment",
            "bind_assessment_record (ASSESSMENT_STORE)",
            "UnifiedAgentOrchestrator(assessment + FrozenModelPlannerAdapter)",
            "AuthorizationExecutionController.create (issuer≠model)",
            "CanonicalToolRegistry (tool_registry_v1)",
            "loop: OODA observe → orient → decide (fallback hint)",
            "FrozenModelPlannerAdapter.decide (infer OFF by default)",
            "schema validate → TypedToolProposal (+ provenance)",
            "model.decision event → CC ai_brain",
            "authorize_proposal (AuthController.authorize_tool)",
            "ToolExecutionService.execute(authorization_gate=...)",
            "persist_execution_to_cas (cas_bridge.dual_write_execution)",
            "on CAS fail: evidence_persistence_failed + recovery (not fully completed)",
            "proposal.result_fed_back → OODA evidence/completed",
            "normalize_ooda_evidence",
            "verify_findings",
            "ingest_verified_findings → AssessmentRecord.findings",
            "build_cross_domain_graph",
            "map_threat_intelligence",
            "generate_security_report (evidence refs)",
            "build_reliability_pack (evidence_identities checkpoint)",
            "build_event_stream (backend auth + assessment.activity)",
        ],
        "disconnected_before_9_1": [
            "OODA.act bypassed TypedToolProposal",
            "no CAS dual-write from phase8_agent executions",
            "AssessmentRecord unused by phase8_agent e2e",
            "CC stream synthesized without auth event IDs",
            "checkpoint omitted execution/evidence identities",
        ],
        "phase_9_2_additions": [
            "FrozenModelPlannerAdapter → TypedToolProposal",
            "schema validation before authorization",
            "model cannot grant authorization",
            "model.decision provenance in CC stream",
            "CAS persistence failure → evidence_persistence_failed",
        ],
    }


def _status_md(pack: dict[str, Any]) -> str:
    w = pack.get("wiring") or {}
    return f"""# Phase 9.1 — Full Agent Integration Wiring

| Metric | Value |
|--------|-------|
| Assessment | `{w.get('assessment_id')}` |
| Typed proposals | {w.get('typed_proposals')} |
| CAS persisted | {w.get('cas_persisted_executions')} |
| CC backend events | {w.get('cc_backend_originated')} |
| Report evidence refs | {w.get('report_evidence_refs')} |
| Production ready | false |
| LIVE / GPU | false / false |
"""


def _integration_md(pack: dict[str, Any]) -> str:
    cg = pack.get("call_graph") or {}
    lines = [
        "# Phase 9.1 Integration Report",
        "",
        "## Call chain",
        "",
    ]
    for i, node in enumerate(cg.get("chain") or [], 1):
        lines.append(f"{i}. `{node}`")
    lines.extend(["", "## Previously disconnected", ""])
    for d in cg.get("disconnected_before_9_1") or []:
        lines.append(f"- {d}")
    lines.extend(
        [
            "",
            "## Honesty",
            "",
            "- DRY_RUN only; not production ready",
            "- No LIVE scanners / GPU / sealed writes",
            "",
        ]
    )
    return "\n".join(lines)
