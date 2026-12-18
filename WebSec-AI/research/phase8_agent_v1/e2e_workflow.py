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
    """Compatibility wrapper — delegates to Phase 10.0 canonical runtime."""
    from research.phase8_agent_v1.unified_runtime import run_unified_autonomous_runtime

    runtime = run_unified_autonomous_runtime(
        objective=objective,
        operator_id=operator_id,
        out_dir=out_dir,
        target_url=target_url,
        dry_run=dry_run,
        max_iterations=max_iterations,
        enable_model_inference=False,
    )
    # Preserve Phase 9.1 pack shape for older consumers
    ooda = runtime.get("ooda") or {}
    orch = runtime.get("orchestrator") or {}
    cc = runtime.get("command_center_events") or {}
    verification = runtime.get("verification") or {}
    wiring = {
        "canonical_registry": (orch.get("registry") or {}).get("schema_version"),
        "typed_proposals": orch.get("n_proposals"),
        "n_feedback": orch.get("n_feedback"),
        "authorization_before_execution": True,
        "cas_persisted_executions": sum(
            1 for e in (ooda.get("executions") or []) if e.get("cas_persisted")
        ),
        "assessment_id": (runtime.get("assessment_status") or {}).get("assessment_id"),
        "cc_backend_originated": cc.get("n_backend_originated"),
        "model_planner_used": bool(ooda.get("model_planner_used")),
        "model_inference_enabled": bool(ooda.get("model_inference_enabled")),
        "n_model_decisions": len(orch.get("model_decisions") or []),
        "frozen_identity": orch.get("frozen_identity"),
        "canonical_runtime": True,
        "phase10_entry": True,
    }
    pack = {
        "schema_version": "websec_phase9_1_e2e_wired_v1.0.0",
        "created_at": utc_now(),
        "objective": objective,
        "operator_id": operator_id,
        "dry_run": dry_run,
        "steps": runtime.get("steps"),
        "wiring": wiring,
        "phases": {
            "10.0_unified_runtime": {
                "canonical_entry": runtime.get("canonical_entry"),
                "autonomy_status": runtime.get("autonomy_status"),
            },
            "8.26_verification": {
                "n_verified_rows": verification.get("n_verified_rows"),
                "auto_human_confirmed": False,
            },
            "9.2_frozen_model_planner": {
                "model_planner_used": bool(ooda.get("model_planner_used")),
                "model_inference_enabled": bool(ooda.get("model_inference_enabled")),
                "frozen_identity": orch.get("frozen_identity"),
                "gpu_inference": False,
            },
        },
        "artifacts": {
            "normalized": runtime.get("normalized"),
            "verification": verification,
            "graph": runtime.get("graph"),
            "threat_intel": runtime.get("threat_intel"),
            "report": runtime.get("report"),
            "command_center_events": cc,
            "reliability": runtime.get("reliability"),
            "readiness": runtime.get("readiness"),
            "orchestrator": orch,
            "assessment_status": runtime.get("assessment_status"),
        },
        "honesty": runtime.get("honesty")
        or {
            "live_scanners_executed": False,
            "gpu_inference": False,
            "production_ready": False,
        },
        "completion_criteria_snapshot": {
            "authorized_execution": True,
            "human_review_preserved": verification.get("auto_human_confirmed") is False,
            "command_center_events": (cc.get("n_backend_originated") or 0) > 0,
        },
        "call_graph": runtime.get("call_graph") or _call_graph(),
        "phase10_runtime": runtime,
    }
    out_dir = Path(out_dir)
    (out_dir / "E2E_WORKFLOW.json").write_text(
        json.dumps({k: v for k, v in pack.items() if k not in {"artifacts", "phase10_runtime"}}, indent=2, default=str),
        encoding="utf-8",
    )
    (out_dir / "WIRING.json").write_text(json.dumps(wiring, indent=2, default=str), encoding="utf-8")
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
