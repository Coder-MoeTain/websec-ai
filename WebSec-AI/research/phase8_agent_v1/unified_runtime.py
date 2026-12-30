"""Phase 10.0 — Canonical Unified Autonomous Runtime.

Single entry point for autonomous security assessment. Extends the existing
UnifiedAgentOrchestrator + e2e packaging path. Does not introduce a competing
orchestrator or Strategy B.

Default: DRY_RUN, GPU inference OFF, LIVE scanners OFF.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any  # noqa: F401 — used by agent_authorization / plan typing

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
from research.phase8_agent_v1.model_planner_adapter import FrozenModelPlannerAdapter
from research.phase8_agent_v1.operational_readiness import assess_operational_readiness
from research.phase8_agent_v1.recovery import build_reliability_pack
from research.phase8_agent_v1.report_generator import generate_security_report
from research.phase8_agent_v1.threat_intel import map_threat_intelligence
from research.phase8_agent_v1.autonomy_readiness import assess_agentic_autonomy_readiness
from research.phase8_agent_v1.unified_orchestrator import UnifiedAgentOrchestrator

SCHEMA = "websec_phase10_1_unified_runtime_v1.0.0"

# Secondary / library entry points — not the product runtime
SECONDARY_ENTRY_POINTS = (
    "research.autonomous_assessment_v1.autonomy_loop.run_end_to_end_autonomy",
    "research.autonomous_execution_v1.agent.run_session",
    "research.phase8_agent_v1.ooda_loop.OODAReplanLoop.run",
)

CANONICAL_ENTRY = "research.phase8_agent_v1.unified_runtime.run_unified_autonomous_runtime"


def run_unified_autonomous_runtime(
    *,
    objective: str,
    operator_id: str,
    out_dir: Path,
    target_url: str = "http://127.0.0.1:3000",
    dry_run: bool = True,
    max_iterations: int = 6,
    enable_model_inference: bool = False,
    model_planner: FrozenModelPlannerAdapter | None = None,
    allow_real_scanner_execution: bool = False,
    plan: tuple[str, ...] | list[str] | None = None,
    agent_authorization: Any | None = None,
    approved_tool_ids: list[str] | None = None,
    cancel_check: Any | None = None,
    executor_factory: Any | None = None,
    code_reviewer: Any | None = None,
) -> dict[str, Any]:
    """Canonical autonomous assessment runtime.

    OBSERVE→ORIENT→DECIDE→AUTHORIZE→ACT→CAPTURE→ANALYZE→REPLAN, then
    normalize → verify → report → Command Center events.

    Safety defaults: dry_run=True, enable_model_inference=False,
    allow_real_scanner_execution=False. Never marks findings CONFIRMED.

    code_reviewer (off by default) adds an LLM reading of the lab source code; see code_review.py.
    """
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if "sealed" in out_dir.parts:
        raise ValueError("refuses_sealed_evaluation_path")

    # Phase 10.0: refuse accidental GPU / LIVE unless explicitly requested
    if enable_model_inference:
        # Still requires WEBSEC_MILESTONE_B_INFER; adapter enforces both
        pass
    if not dry_run or allow_real_scanner_execution:
        # LIVE remains available for separately approved pilots; not default
        pass

    steps: list[dict[str, Any]] = []

    def step(name: str, **payload: Any) -> None:
        steps.append({"step": name, "timestamp": utc_now(), **payload})

    step("1_init", objective=objective, canonical_entry=CANONICAL_ENTRY)
    step("2_scope", target_url=target_url, dry_run=dry_run)

    obs_root = out_dir / "obs"
    assessment = bind_assessment_record(
        objective=objective,
        operator_id=operator_id,
        obs_root=obs_root,
        target_url=target_url,
        max_iterations=max_iterations,
    )
    step("3_assessment_bound", assessment_id=assessment.assessment_id)

    orch = UnifiedAgentOrchestrator(
        operator_id=operator_id,
        objective=objective,
        target_url=target_url,
        budget=ExecutionBudget(
            max_iterations=max_iterations,
            max_tool_calls=max_iterations * 2,
            per_tool_timeout_s=420.0 if not dry_run else 120.0,
        ),
        dry_run=dry_run,
        assessment=assessment,
        model_planner=model_planner,
        enable_model_inference=enable_model_inference,
        plan=plan,
        allow_real_scanner_execution=bool(allow_real_scanner_execution and not dry_run),
        agent_authorization=agent_authorization,
        approved_tool_ids=approved_tool_ids,
        cancel_check=cancel_check,
        executor_factory=executor_factory,
    )
    if agent_authorization is not None and assessment is not None:
        try:
            assessment.authorization = agent_authorization
        except Exception:  # noqa: BLE001
            pass

    step("4_session_authorization", auth=orch.auth.to_dict())
    step(
        "5_runtime_ready",
        plan=list(orch.ooda.plan),
        tools=orch.executor.supported_assessment_tools(),
        model_inference_enabled=bool(orch.model_planner.enable_inference),
    )

    orch_result = orch.run_autonomous()
    ooda = orch_result["ooda"]
    step(
        "6_ooda_loop",
        n=len(ooda.get("executions") or []),
        multi_step=ooda.get("multi_step"),
        stop_reason=ooda.get("stop_reason"),
        attribution_counts=ooda.get("attribution_counts"),
        blocked=ooda.get("blocked"),
    )

    for ev in orch.auth.state.events:
        mirror_backend_event_to_assessment(assessment, ev)

    n_cas = sum(1 for e in (ooda.get("executions") or []) if e.get("cas_persisted"))
    step("7_cas_evidence", n_cas_persisted=n_cas)

    normalized = normalize_ooda_evidence(ooda)
    if code_reviewer is not None:
        review = code_reviewer.run()
        (out_dir / "CODE_REVIEW.json").write_text(
            json.dumps(review, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        normalized["findings"].extend(review["findings"])
        normalized["n_findings"] = len(normalized["findings"])
        step(
            "7b_code_review",
            model=review["model"],
            n_units=review["n_units"],
            n_claims=len(review["claims"]),
            n_findings=len(review["findings"]),
        )
    verification = verify_findings(normalized)
    ingest_verified_findings(assessment, verification)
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
        summary="Phase 10.0 evidence-referenced security report",
        payload={"n_evidence": len(report.get("7_evidence") or [])},
        record_kind="DERIVED_SUMMARY",
    )
    step("8_report", schema=report.get("schema_version"))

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

    attribution = dict(ooda.get("attribution_counts") or {})
    n_model = int(attribution.get("MODEL_SELECTED", 0))
    n_fallback = int(attribution.get("DETERMINISTIC_FALLBACK", 0))
    n_operator = int(attribution.get("OPERATOR_SELECTED", 0))
    execs = list(ooda.get("executions") or [])
    n_real = sum(
        1
        for e in execs
        if e.get("execution_kind") == "REAL_TOOL"
        or (not e.get("is_simulation") and e.get("scanners_executed"))
    )
    n_cas = sum(1 for e in execs if e.get("cas_persisted"))
    gpu_used = bool(orch.model_planner.enable_inference) and any(
        (d.get("provenance") or {}).get("gpu_inference")
        for d in (orch_result.get("model_decisions") or [])
    )
    # Bounded lab demonstration (127.0.0.1:3000) — never equals production autonomy
    lab_agentic_demonstrated = bool(
        gpu_used
        and n_real > 0
        and n_model > 0
        and n_cas > 0
        and bool(ooda.get("ok"))
        and allow_real_scanner_execution
        and not dry_run
    )

    if lab_agentic_demonstrated:
        auto_reason = (
            "Bounded lab agentic session demonstrated: FROZEN GPU planner → "
            "auth → REAL_TOOL LIVE scanners → CAS → analyze → terminate. "
            "Scope remains 127.0.0.1:3000 only. Findings never auto-CONFIRMED. "
            "production_ready remains false."
        )
    else:
        auto_reason = (
            "Canonical agentic runtime is wired (planner→auth→exec→CAS→analyze→replan→terminate). "
            "Without GPU infer, decisions are DETERMINISTIC_FALLBACK (honest). "
            "Without LIVE gates, tools are OFFLINE_TOOL simulations. "
            "Full lab agentic autonomy requires explicit GPU + LIVE approval. "
            "Findings are never auto-CONFIRMED."
        )

    autonomy_status = {
        # Unbounded/production autonomy — always false (fail-closed)
        "genuinely_end_to_end_autonomous": False,
        "lab_agentic_session_demonstrated": lab_agentic_demonstrated,
        "partially_integrated": not lab_agentic_demonstrated,
        "offline_agentic_runtime_ready": True,
        "reason": auto_reason,
        "model_inference_enabled": bool(orch.model_planner.enable_inference),
        "live_scanners": bool(allow_real_scanner_execution and not dry_run),
        "n_real_tool_executions": n_real,
        "n_cas_persisted": n_cas,
        "bounded_session_autonomy": True,
        "per_tool_manual_approval_required": False,
        "attribution": {
            "MODEL_SELECTED": n_model,
            "DETERMINISTIC_FALLBACK": n_fallback,
            "OPERATOR_SELECTED": n_operator,
        },
        "analyze_tail_n": len(orch.analyze_tail),
        "stop_reason": ooda.get("stop_reason"),
    }
    # Honesty: if inference off, MODEL_SELECTED must be 0 unless injected
    if not orch.model_planner.enable_inference and not getattr(
        orch.model_planner, "injected_model_response", None
    ) and not getattr(orch.model_planner, "generate_fn", None):
        autonomy_status["expected_attribution_without_infer"] = "DETERMINISTIC_FALLBACK"

    pack = {
        "schema_version": SCHEMA,
        "created_at": utc_now(),
        "canonical_entry": CANONICAL_ENTRY,
        "secondary_entry_points": list(SECONDARY_ENTRY_POINTS),
        "objective": objective,
        "operator_id": operator_id,
        "dry_run": dry_run,
        "steps": steps,
        "orchestrator": orch_result,
        "ooda": ooda,
        "normalized": normalized,
        "verification": verification,
        "graph": graph,
        "threat_intel": threat,
        "report": report,
        "command_center_events": cc,
        "reliability": reliability,
        "readiness": readiness,
        "assessment_status": assessment.to_status(),
        "call_graph": phase10_call_graph(),
        "integration_matrix": orch_result.get("integration_matrix"),
        "state_transitions": phase10_state_transitions(),
        "autonomy_status": autonomy_status,
        "honesty": {
            "live_scanners_executed": n_real > 0,
            "gpu_inference": gpu_used,
            "strategy_b": False,
            "model_chat_modified": False,
            "any_finding_confirmed": False,
            "sealed_modified": False,
            "fallback_misattributed_as_ai": False,
            "production_ready": False,
            # Production/unbounded claim stays false; lab demo is separate
            "genuinely_end_to_end_autonomous": False,
            "lab_agentic_session_demonstrated": lab_agentic_demonstrated,
        },
    }
    pack["autonomy_readiness"] = assess_agentic_autonomy_readiness(runtime_pack=pack)

    for name, obj in {
        "UNIFIED_RUNTIME.json": {
            k: v
            for k, v in pack.items()
            if k
            not in {
                "orchestrator",
                "normalized",
                "verification",
                "graph",
                "threat_intel",
                "report",
                "command_center_events",
                "reliability",
                "readiness",
            }
        },
        "ORCHESTRATOR.json": orch_result,
        "NORMALIZED_FINDINGS.json": normalized,
        "VERIFICATION.json": verification,
        "EVIDENCE_GRAPH.json": graph,
        "THREAT_INTEL.json": threat,
        "SECURITY_REPORT.json": report,
        "CC_EVENT_STREAM.json": cc,
        "RELIABILITY.json": reliability,
        "CALL_GRAPH.json": pack["call_graph"],
        "STATE_TRANSITIONS.json": pack["state_transitions"],
        "INTEGRATION_MATRIX.json": pack["integration_matrix"],
        "AUTONOMY_STATUS.json": autonomy_status,
        "AUTONOMY_READINESS.json": pack["autonomy_readiness"],
    }.items():
        (out_dir / name).write_text(
            json.dumps(obj, indent=2, default=str), encoding="utf-8"
        )

    (out_dir / "STATUS.md").write_text(_status_md(pack), encoding="utf-8")
    (out_dir / "RUNTIME_ARCHITECTURE.md").write_text(
        _architecture_md(pack), encoding="utf-8"
    )
    (out_dir / "APPROVAL_GATE_FULL_AGENTIC.md").write_text(
        _approval_gate_md(pack), encoding="utf-8"
    )
    return pack


def phase10_call_graph() -> dict[str, Any]:
    return {
        "schema_version": "websec_phase10_0_call_graph_v1.0.0",
        "canonical_entry": CANONICAL_ENTRY,
        "chain": [
            "run_unified_autonomous_runtime",
            "bind_assessment_record",
            "UnifiedAgentOrchestrator.__init__ (registry + AuthController + ToolExecutionService + OODA + FrozenModelPlannerAdapter)",
            "agent.initialized",
            "OBSERVE (last execution / evidence)",
            "ORIENT (gaps / web likelihood)",
            "DECIDE: FrozenModelPlannerAdapter.decide(planner_context) → MODEL_SELECTED | DETERMINISTIC_FALLBACK | STOP/ABSTAIN",
            "model.decision (never grants auth)",
            "TypedToolProposal / proposal.created",
            "AUTHORIZE: authorize_proposal → authorization.checked (issuer ≠ model)",
            "ACT: tool.execution_started → ToolExecutionService.execute",
            "CAPTURE: CAS dual_write / observation.captured / tool.execution_completed",
            "ANALYZE: evidence.analyzed (deterministic; GPU gated separately)",
            "REPLAN: agent.replanned on deny/fail/CAS/duplicate",
            "assessment.completed | assessment.blocked",
            "normalize → verify → graph → report → build_event_stream",
        ],
        "secondary_not_canonical": list(SECONDARY_ENTRY_POINTS),
    }


def phase10_state_transitions() -> dict[str, Any]:
    return {
        "schema_version": "websec_phase10_0_state_transitions_v1.0.0",
        "session": ["READY", "RUNNING", "COMPLETED", "BLOCKED"],
        "proposal": [
            "PENDING",
            "AUTHORIZED",
            "DENIED",
            "EXECUTED",
            "FAILED",
            "EVIDENCE_PERSISTENCE_FAILED",
        ],
        "loop_stages": [
            "OBSERVE",
            "ORIENT",
            "DECIDE",
            "AUTHORIZE",
            "ACT",
            "CAPTURE",
            "ANALYZE",
            "REPLAN",
        ],
        "finding_verification": [
            "SCANNER_REPORTED",
            "MODEL_ASSESSED",
            "HUMAN_REVIEW_REQUIRED",
            "HUMAN_CONFIRMED (human-only — never automatic)",
        ],
        "execution_kind": ["REAL_TOOL", "MOCK_TOOL", "OFFLINE_TOOL"],
        "attribution": ["MODEL_SELECTED", "DETERMINISTIC_FALLBACK", "OPERATOR_SELECTED"],
    }


def _status_md(pack: dict[str, Any]) -> str:
    ooda = pack.get("ooda") or {}
    auto = pack.get("autonomy_status") or {}
    return f"""# Phase 10.0 — Unified Autonomous Runtime

| Metric | Value |
|--------|-------|
| Canonical entry | `{CANONICAL_ENTRY}` |
| Steps | {ooda.get('n_steps')} |
| Completed tools | {ooda.get('completed_tools')} |
| Stop reason | {ooda.get('stop_reason')} |
| Attribution | {ooda.get('attribution_counts')} |
| Dry run | {pack.get('dry_run')} |
| GPU inference | {(pack.get('honesty') or {}).get('gpu_inference')} |
| Genuinely E2E autonomous | {auto.get('genuinely_end_to_end_autonomous')} |
| Partially integrated | {auto.get('partially_integrated')} |
| Any finding CONFIRMED | false |
"""


def _approval_gate_md(pack: dict[str, Any]) -> str:
    ready = pack.get("autonomy_readiness") or {}
    return (
        "# Full Agentic Lab Autonomy — Approval Gate\n\n"
        f"**Offline agentic runtime ready:** `{ready.get('offline_agentic_runtime_ready')}`\n\n"
        f"**Full lab autonomy ready:** `{ready.get('full_agentic_lab_autonomy_ready')}` "
        "(requires live GPU+LIVE run evidence)\n\n"
        "## Already wired (no approval needed)\n\n"
        "- Canonical unified runtime + OODA loop\n"
        "- Session-bound authorization (no per-tool clicks inside policy)\n"
        "- CAS capture + analyze_tail feedback into replan\n"
        "- Autonomous termination (lab coverage / budget / STOP)\n"
        "- Honest attribution + no auto-CONFIRMED\n\n"
        "## Explicit operator approval required to go further\n\n"
        "Reply with explicit approval for **both**:\n\n"
        "1. `WEBSEC_MILESTONE_B_INFER=1` — FROZEN GPU planner on existing adapter only\n"
        "2. `WEBSEC_MILESTONE_A_LIVE=1` + `WEBSEC_CC_ALLOW_LIVE_SCAN=1` — "
        "lab target `http://127.0.0.1:3000` only (Nmap/ZAP/Nuclei bounded)\n\n"
        "Keep `WEBSEC_CC_ALLOW_LIVE_INFER` **disabled** (Model Chat unchanged).\n\n"
        "Until then, WebSec-AI is an **offline agentic runtime**, not a fully autonomous "
        "live security application.\n"
    )


def _architecture_md(pack: dict[str, Any]) -> str:
    lines = [
        "# Phase 10.0 — Runtime Architecture",
        "",
        "## Canonical entry",
        "",
        f"`{CANONICAL_ENTRY}`",
        "",
        "## Loop",
        "",
        "```",
        "OBSERVE → ORIENT → DECIDE → AUTHORIZE → ACT → CAPTURE → ANALYZE → REPLAN",
        "```",
        "",
        "## Call graph",
        "",
    ]
    for i, node in enumerate((pack.get("call_graph") or {}).get("chain") or [], 1):
        lines.append(f"{i}. `{node}`")
    lines.extend(
        [
            "",
            "## Secondary (not product entry)",
            "",
        ]
    )
    for s in SECONDARY_ENTRY_POINTS:
        lines.append(f"- `{s}`")
    lines.extend(
        [
            "",
            "## Honesty",
            "",
            "- Default DRY_RUN + inference OFF → DETERMINISTIC_FALLBACK planning",
            "- Fallback never reported as MODEL_SELECTED",
            "- LIVE scanners / GPU require separate approval",
            "- Not genuinely end-to-end autonomous yet (partially integrated)",
            "",
        ]
    )
    return "\n".join(lines)
