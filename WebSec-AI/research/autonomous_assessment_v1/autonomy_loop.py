"""Milestone E — End-to-end autonomy composing A–D (fail-closed LIVE/GPU)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from research.authorization_v1.schema import AgentAuthorization
from research.autonomous_assessment_v1 import orchestrator as orch
from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE
from research.autonomous_assessment_v1.blinded_gt import (
    build_blinded_review_package,
    compute_reviewer_agreement,
)
from research.autonomous_assessment_v1.context_bridge import build_planner_evidence_pack
from research.autonomous_assessment_v1.corroboration_bridge import analyze_independence
from research.autonomous_assessment_v1.eval_harness import score_lab_ground_truth
from research.autonomous_assessment_v1.report import build_final_report
from research.autonomous_assessment_v1.review_workflow import queue_pending_reviews
from research.autonomous_execution_v1.policy import LAB_TARGET


def run_end_to_end_autonomy(
    *,
    objective: str,
    operator_id: str,
    authorization: AgentAuthorization | dict[str, Any],
    mode: str = "DRY_RUN",
    obs_root: Path | str | None = None,
    auto_approve: bool = True,
    max_iterations: int = 6,
    ground_truth: list[dict[str, Any]] | None = None,
    session_policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Full loop: create → authorize → propose/execute → evidence → review queue → report.

    LIVE requires Milestone A gates; GPU planning requires Milestone B env.
    Does not auto-confirm findings.
    """
    if mode not in {"DRY_RUN", "LIVE", "MOCK"}:
        return {"ok": False, "error": "invalid_mode"}

    rec = ASSESSMENT_STORE.create(
        objective=objective,
        operator_id=operator_id,
        mode=mode,  # type: ignore[arg-type]
        target_url=LAB_TARGET,
        obs_root=obs_root,
        auto_approve_dry_run=auto_approve and mode != "LIVE",
        max_iterations=max_iterations,
        session_policy=session_policy,
    )
    rec.milestones_enabled["E_e2e_autonomy"] = True
    rec.milestones_enabled["A_live"] = mode == "LIVE"
    rec.milestones_enabled["B_gpu_planning"] = bool(
        (session_policy or {}).get("injected_model_response")
        or __import__("os").environ.get("WEBSEC_MILESTONE_B_INFER", "").strip().lower()
        in {"1", "true", "yes"}
    )

    # Rewrite session_id to the newly created assessment session (Operator auth still required)
    if isinstance(authorization, dict):
        auth_payload = dict(authorization)
        auth_payload["session_id"] = rec.session_id
        if auth_payload.get("issuer", "").lower() in {"llm", "model", "agent", "frozen", "ai"}:
            return {"ok": False, "error": "llm_cannot_issue_authorization"}
    else:
        data = authorization.model_dump()
        data["session_id"] = rec.session_id
        auth_payload = data

    bind = orch.bind_authorization(rec.assessment_id, auth_payload)
    if not bind.get("ok"):
        return {**bind, "assessment_id": rec.assessment_id}

    if mode == "LIVE" and not auto_approve:
        # Manual per-action path: propose once and wait
        prop = orch.propose_next(rec.assessment_id)
        return {
            "ok": True,
            "status": "WAITING_APPROVAL",
            "assessment": rec.to_status(),
            "proposal": prop.get("proposal"),
            "note": "LIVE requires explicit per-action approve/execute",
        }

    if mode == "LIVE" and auto_approve:
        # Still refuse silent LIVE auto-run unless explicit policy flag
        if not (session_policy or {}).get("allow_live_auto_approve"):
            rec.status = "BLOCKED"
            rec.stop_reason = "live_auto_approve_requires_session_policy_flag"
            return {
                "ok": False,
                "error": rec.stop_reason,
                "assessment": rec.to_status(),
            }

    if mode in {"DRY_RUN", "MOCK"}:
        out = orch.run_dry_end_to_end(rec.assessment_id)
    else:
        # LIVE auto path: propose→approve→execute bounded loop
        out = _run_live_bounded(rec.assessment_id)

    rec = ASSESSMENT_STORE.get(rec.assessment_id)
    assert rec is not None

    # Milestone C — evidence intelligence (pack + corroboration; pipeline already ran per execute)
    pack = build_planner_evidence_pack(rec)
    corr = analyze_independence(rec)
    pipeline_stages = [
        a
        for a in rec.activity
        if str(a.get("event_type", "")).startswith("pipeline.")
    ]

    # Milestone D — review queue + blinded package (no auto-confirm)
    queue = queue_pending_reviews(rec)
    blinded = build_blinded_review_package(rec)
    agreement = compute_reviewer_agreement(rec)

    # Milestone F — optional lab GT
    eval_result = None
    if ground_truth is not None:
        eval_result = score_lab_ground_truth(rec, ground_truth)

    # Attribution audit (B: FROZEN typed primary)
    attr_counts: dict[str, int] = {}
    for p in rec.proposals:
        attr_counts[p.attribution] = attr_counts.get(p.attribution, 0) + 1

    rec.final_report = build_final_report(rec)
    if rec.final_report is not None:
        rec.final_report["milestones"] = dict(rec.milestones_enabled)
        rec.final_report["evidence_pack_tail"] = pack
        rec.final_report["corroboration"] = corr
        rec.final_report["review_queue_status"] = queue
        rec.final_report["blinded_package_summary"] = {
            "n_cases": blinded.get("n_cases"),
            "blinded": True,
            "gold_absent": True,
        }
        rec.final_report["reviewer_agreement"] = agreement
        rec.final_report["eval_results"] = eval_result
        rec.final_report["attribution_counts"] = attr_counts
        rec.final_report["pipeline_stage_events"] = len(pipeline_stages)

    rec.append_activity(
        "e2e_autonomy_completed",
        summary=f"E2E autonomy mode={mode} stop={rec.stop_reason}",
        payload={
            "mode": mode,
            "milestones": rec.milestones_enabled,
            "scanners_executed": rec.scanners_executed,
            "gpu_inference": rec.gpu_inference,
            "attribution_counts": attr_counts,
        },
    )

    return {
        "ok": rec.status == "COMPLETED" or out.get("ok"),
        "assessment": rec.to_status(),
        "final_report": rec.final_report,
        "review_queue": queue,
        "corroboration": corr,
        "blinded_package": blinded,
        "reviewer_agreement": agreement,
        "attribution_counts": attr_counts,
        "pipeline_stage_events": len(pipeline_stages),
        "eval_results": eval_result,
        "scanners_executed": rec.scanners_executed,
        "gpu_inference": rec.gpu_inference,
        "milestones": rec.milestones_enabled,
    }


def _run_live_bounded(assessment_id: str) -> dict[str, Any]:
    rec = ASSESSMENT_STORE.get(assessment_id)
    if not rec:
        return {"ok": False, "error": "assessment_not_found"}
    results: list[dict[str, Any]] = []
    while rec.iterations < rec.max_iterations:
        if rec.cancel_requested:
            break
        prop = orch.propose_next(assessment_id)
        if not prop.get("ok") or not prop.get("proposal"):
            break
        pid = prop["proposal"]["proposal_id"]
        appr = orch.approve_action(assessment_id, pid)
        if not appr.get("ok"):
            results.append(appr)
            break
        exe = orch.execute_approved(assessment_id, pid)
        results.append(exe)
        if not exe.get("ok") and exe.get("error") in {
            "duplicate_execution_blocked",
            "invocation_budget_exhausted",
            "cancelled",
        }:
            break
        rec = ASSESSMENT_STORE.get(assessment_id)
        if not rec:
            break
        sess = rec.auto_session()
        if sess and sess.budget_remaining()["invocations_remaining"] <= 0:
            rec.stop_reason = "invocation_budget_exhausted"
            break

    rec = ASSESSMENT_STORE.get(assessment_id)
    if rec and rec.status not in {"CANCELLED", "BLOCKED", "WAITING_APPROVAL"}:
        rec.status = "COMPLETED"
        rec.stop_reason = rec.stop_reason or "completed"
    return {"ok": True, "results": results}
