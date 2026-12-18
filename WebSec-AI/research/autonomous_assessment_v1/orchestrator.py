"""End-to-end OODA orchestrator for Phase 8.12 assessments."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any
from uuid import uuid4

from research.authorization_v1.boundary import enforce_authorization
from research.authorization_v1.schema import AgentAuthorization
from research.autonomous_assessment_v1.assessment import (
    ASSESSMENT_STORE,
    ActionProposal,
    AssessmentRecord,
)
from research.autonomous_assessment_v1.cas_bridge import dual_write_execution
from research.autonomous_assessment_v1.context_bridge import build_planner_evidence_pack
from research.autonomous_assessment_v1.evidence_pipeline import run_evidence_intelligence_chain
from research.autonomous_assessment_v1.frozen_planner import decide_next_proposal
from research.autonomous_assessment_v1.live_execute import execute_live_tool
from research.autonomous_assessment_v1.live_gate import evaluate_live_gates
from research.autonomous_assessment_v1.report import build_final_report
from research.autonomous_assessment_v1.review_workflow import (
    adjudicate,
    submit_dual_review,
    submit_human_review,
)
from research.autonomous_execution_v1 import agent as auto_agent
from research.autonomous_execution_v1.dry_run import simulate_execution
from research.autonomous_execution_v1.events import utc_now
from research.autonomous_execution_v1.validate import validate_autonomous_proposal
from research.practical.task_6_23.paths import EXPECTED_ADAPTER_SHA256


def bind_authorization(
    assessment_id: str,
    authorization: AgentAuthorization | dict[str, Any],
) -> dict[str, Any]:
    rec = ASSESSMENT_STORE.get(assessment_id)
    if not rec:
        return {"ok": False, "error": "assessment_not_found"}
    result = auto_agent.bind_authorization(rec.session_id, authorization)
    if result.get("ok"):
        rec.status = "AUTHORIZED"
        auth = rec.auto_session().authorization if rec.auto_session() else None
        rec.append_activity(
            "operator_authorization_granted",
            summary="Operator authorization bound to assessment session",
            payload={
                "authorization_id": auth.authorization_id if auth else None,
                "issuer": auth.issuer if auth else None,
            },
        )
    else:
        rec.append_activity(
            "operator_authorization_denied",
            summary=f"Authorization rejected: {result.get('error')}",
            payload=result,
        )
    return {**result, "assessment": rec.to_status()}


def _decide_proposal(
    rec: AssessmentRecord,
    *,
    injected_model_response: str | None = None,
) -> dict[str, Any] | None:
    """Milestone B: FROZEN typed proposal primary; DETERMINISTIC_FALLBACK last resort."""
    sess = rec.auto_session()
    if not sess:
        return None
    policy = sess.session_policy or {}
    pack = build_planner_evidence_pack(rec)
    generate_fn = policy.get("generate_fn")  # tests only; never grants auth
    decision = decide_next_proposal(
        sess,
        objective=rec.objective,
        injected_model_response=injected_model_response
        or policy.get("injected_model_response"),
        evidence_pack=pack,
        generate_fn=generate_fn,
    )
    if decision and decision.get("gpu_inference"):
        rec.gpu_inference = True
        rec.milestones_enabled["B_gpu_planning"] = True
    elif decision and decision.get("attribution") in {
        "MODEL_PROPOSAL",
        "FROZEN_TYPED_PROPOSAL",
    }:
        rec.milestones_enabled["B_gpu_planning"] = True
    return decision


def propose_next(assessment_id: str) -> dict[str, Any]:
    rec = ASSESSMENT_STORE.get(assessment_id)
    if not rec:
        return {"ok": False, "error": "assessment_not_found"}
    if rec.cancel_requested:
        rec.status = "CANCELLED"
        return {"ok": False, "error": "cancelled", "assessment": rec.to_status()}
    sess = rec.auto_session()
    if not sess:
        return {"ok": False, "error": "session_missing"}
    if sess.authorization is None:
        rec.status = "BLOCKED"
        rec.stop_reason = "authorization_required"
        rec.append_activity(
            "operator_authorization_denied",
            summary="Proposal blocked — no session authorization",
        )
        return {"ok": False, "error": "authorization_required", "assessment": rec.to_status()}

    # Supersede prior pending
    for p in rec.proposals:
        if p.status == "PENDING":
            p.status = "SUPERSEDED"

    rec.ooda_stage = "AI_REASONING"
    from research.autonomous_assessment_v1.frozen_planner import cached_frozen_identity

    frozen = cached_frozen_identity()
    rec.frozen_adapter_sha256 = frozen.get("adapter_sha256") or EXPECTED_ADAPTER_SHA256
    rec.append_activity(
        "model_inference_started",
        summary="FROZEN typed planner invoked (Milestone B)",
        payload={"frozen_check": frozen},
    )

    decision = _decide_proposal(rec)
    rec.gpu_inference = bool(decision and decision.get("gpu_inference"))
    rec.append_activity(
        "model_inference_completed",
        summary="Planner completed" if decision else "Planner returned no tool",
        payload={
            "has_proposal": decision is not None,
            "attribution": decision.get("attribution") if decision else None,
            "planner": decision.get("planner") if decision else None,
            "raw_model_output_available": bool(
                decision and decision.get("raw_model_output")
            ),
            "gpu_inference": bool(decision and decision.get("gpu_inference")),
            "prior_model_error": decision.get("prior_model_error") if decision else None,
        },
    )
    if decision is None:
        rec.stop_reason = "objective_complete_or_no_safe_tool"
        rec.status = "COMPLETED"
        rec.ooda_stage = "COMPLETED"
        rec.final_report = build_final_report(rec)
        rec.append_activity(
            "assessment_completed",
            summary="No further safe tool; assessment complete",
            payload={"stop_reason": rec.stop_reason},
        )
        return {
            "ok": True,
            "proposal": None,
            "assessment": rec.to_status(),
            "final_report": rec.final_report,
        }

    rec.ooda_stage = "TOOL_PROPOSAL"
    parsed = {
        "tool_id": decision["tool_id"],
        "arguments": decision["arguments"],
        "rationale": decision["rationale"],
    }
    rec.append_activity(
        "parsed_proposal",
        summary=f"Proposed {decision['tool_id']}",
        payload=parsed,
        tool_id=decision["tool_id"],
    )

    rec.ooda_stage = "SCHEMA_VALIDATION"
    v = validate_autonomous_proposal(
        tool_id=decision["tool_id"],
        arguments=decision["arguments"],
        session_policy=sess.session_policy,
    )
    rec.append_activity(
        "schema_validation",
        summary=f"Schema validation ok={v['ok']}",
        payload={"ok": v["ok"], "reasons": v["reasons"]},
        tool_id=decision["tool_id"],
    )
    rec.ooda_stage = "POLICY_VALIDATION"
    rec.append_activity(
        "policy_decision",
        summary=f"Policy ok={v['ok']} fingerprint={v.get('fingerprint')}",
        payload=v,
        tool_id=decision["tool_id"],
    )
    if not v["ok"]:
        rec.status = "BLOCKED"
        rec.stop_reason = f"proposal_rejected:{','.join(v['reasons'])}"
        return {"ok": False, "error": "proposal_rejected", "reasons": v["reasons"]}

    proposal = ActionProposal(
        proposal_id=f"prop_{uuid4().hex[:12]}",
        assessment_id=rec.assessment_id,
        session_id=rec.session_id,
        tool_id=decision["tool_id"],
        arguments=v["normalized_arguments"],
        fingerprint=v["fingerprint"],
        rationale=decision["rationale"],
        planner=decision.get("planner", "frozen_typed_offline_policy"),
        attribution=decision.get("attribution", "FROZEN_TYPED_PROPOSAL"),
        created_at=utc_now(),
        raw_model_output=decision.get("raw_model_output"),
        parsed_proposal={
            **parsed,
            "typed_proposal": decision.get("typed_proposal"),
        },
        schema_validation={"ok": v["ok"], "reasons": v["reasons"]},
        policy_validation={"ok": v["ok"], "fingerprint": v["fingerprint"]},
    )
    rec.proposals.append(proposal)
    rec.status = "WAITING_APPROVAL"
    rec.ooda_stage = "WAITING_APPROVAL"
    rec.append_activity(
        "proposal_awaiting_approval",
        summary=f"Action {proposal.tool_id} awaiting operator approval",
        payload=proposal.to_dict(),
        tool_id=proposal.tool_id,
    )
    return {"ok": True, "proposal": proposal.to_dict(), "assessment": rec.to_status()}


def approve_action(
    assessment_id: str,
    proposal_id: str,
    *,
    authorization: AgentAuthorization | dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Approve a presented action. Auth must cover exact tool/args; invalidate on mismatch."""
    rec = ASSESSMENT_STORE.get(assessment_id)
    if not rec:
        return {"ok": False, "error": "assessment_not_found"}
    proposal = next((p for p in rec.proposals if p.proposal_id == proposal_id), None)
    if proposal is None:
        return {"ok": False, "error": "proposal_not_found"}
    if proposal.status != "PENDING":
        return {"ok": False, "error": f"proposal_not_pending:{proposal.status}"}

    sess = rec.auto_session()
    if not sess:
        return {"ok": False, "error": "session_missing"}

    # Optional re-bind — LLM issuers rejected by bind_authorization
    if authorization is not None:
        bind = bind_authorization(assessment_id, authorization)
        if not bind.get("ok"):
            return bind
        sess = rec.auto_session()

    auth = sess.authorization if sess else None
    if auth is None:
        rec.append_activity(
            "operator_authorization_denied",
            summary="Approve failed — missing authorization",
        )
        return {"ok": False, "error": "authorization_required"}

    # Invalidate if auth tool set / scope no longer matches proposal
    decision = enforce_authorization(
        auth=auth,
        tool_id=proposal.tool_id,
        arguments=proposal.arguments,
        session_id=rec.session_id,
    )
    # Re-validate fingerprint still matches current args
    v = validate_autonomous_proposal(
        tool_id=proposal.tool_id,
        arguments=proposal.arguments,
        session_policy=sess.session_policy,
    )
    if not v["ok"] or v["fingerprint"] != proposal.fingerprint:
        proposal.status = "EXPIRED"
        rec.append_activity(
            "operator_authorization_denied",
            summary="Proposal invalidated — args/fingerprint mismatch",
            payload={"proposal_id": proposal_id, "reasons": v.get("reasons")},
        )
        return {"ok": False, "error": "authorization_invalidated_args_changed"}

    hard = any(
        str(r).startswith(p)
        for r in decision.reasons
        for p in (
            "authorization_missing",
            "authorization_revoked",
            "authorization_expired",
            "session_mismatch",
            "tool_not_permitted",
            "unknown_tool",
            "target_out_of_scope",
            "hostname_alias",
        )
    )
    # For LIVE, also require allow_real and env — checked at execute
    if hard:
        proposal.status = "DENIED"
        proposal.denied_at = utc_now()
        proposal.deny_reason = ",".join(decision.reasons)
        rec.append_activity(
            "operator_authorization_denied",
            summary="Approve denied by authorization boundary",
            payload=decision.to_dict(),
            tool_id=proposal.tool_id,
        )
        return {"ok": False, "error": "authorization_denied", "decision": decision.to_dict()}

    proposal.status = "APPROVED"
    proposal.approved_at = utc_now()
    proposal.authorization_id = auth.authorization_id
    rec.append_activity(
        "operator_authorization_granted",
        summary=f"Operator approved {proposal.tool_id}",
        payload={
            "proposal_id": proposal_id,
            "authorization_id": auth.authorization_id,
            "tool_id": proposal.tool_id,
            "fingerprint": proposal.fingerprint,
            "attribution": proposal.attribution,
        },
        tool_id=proposal.tool_id,
    )
    return {"ok": True, "proposal": proposal.to_dict(), "assessment": rec.to_status()}


def deny_action(assessment_id: str, proposal_id: str, *, reason: str = "operator_denied") -> dict[str, Any]:
    rec = ASSESSMENT_STORE.get(assessment_id)
    if not rec:
        return {"ok": False, "error": "assessment_not_found"}
    proposal = next((p for p in rec.proposals if p.proposal_id == proposal_id), None)
    if proposal is None:
        return {"ok": False, "error": "proposal_not_found"}
    proposal.status = "DENIED"
    proposal.denied_at = utc_now()
    proposal.deny_reason = reason
    rec.append_activity(
        "operator_authorization_denied",
        summary=f"Operator denied {proposal.tool_id}",
        payload={"proposal_id": proposal_id, "reason": reason},
        tool_id=proposal.tool_id,
    )
    return {"ok": True, "proposal": proposal.to_dict(), "assessment": rec.to_status()}


def execute_approved(assessment_id: str, proposal_id: str) -> dict[str, Any]:
    rec = ASSESSMENT_STORE.get(assessment_id)
    if not rec:
        return {"ok": False, "error": "assessment_not_found"}
    if rec.cancel_requested:
        rec.status = "CANCELLED"
        return {"ok": False, "error": "cancelled"}
    proposal = next((p for p in rec.proposals if p.proposal_id == proposal_id), None)
    if proposal is None:
        return {"ok": False, "error": "proposal_not_found"}
    if proposal.status != "APPROVED":
        return {"ok": False, "error": f"proposal_not_approved:{proposal.status}"}

    sess = rec.auto_session()
    if not sess or not sess.authorization:
        return {"ok": False, "error": "authorization_required"}

    # Budget / duplicate checks
    budget = sess.budget_remaining()
    if budget["invocations_remaining"] <= 0:
        rec.stop_reason = "invocation_budget_exhausted"
        rec.status = "COMPLETED"
        return {"ok": False, "error": "invocation_budget_exhausted"}
    if sess.fingerprints_used.get(proposal.fingerprint, 0) >= int(
        sess.budgets["max_identical_fingerprint"]
    ):
        rec.stop_reason = "duplicate_execution_blocked"
        rec.append_activity(
            "tool_execution_failed",
            summary="Duplicate fingerprint blocked",
            payload={"fingerprint": proposal.fingerprint},
            tool_id=proposal.tool_id,
        )
        return {"ok": False, "error": "duplicate_execution_blocked"}

    auth = sess.authorization
    timeout = float(sess.budgets.get("per_tool_timeout_seconds", 60.0))

    live_gates: dict[str, Any] | None = None
    if rec.mode == "LIVE":
        live_gates = evaluate_live_gates(
            authorization=auth,
            tool_id=proposal.tool_id,
            arguments=proposal.arguments,
            session_id=rec.session_id,
            target_url=rec.target_url,
        )
        rec.append_activity(
            "policy_decision",
            summary="LIVE gate evaluation",
            payload=live_gates,
            tool_id=proposal.tool_id,
        )
        if not live_gates["gates_ok"] or not live_gates["subprocess_allowed"]:
            rec.status = "BLOCKED"
            rec.stop_reason = live_gates.get("deferred_reason") or ",".join(
                live_gates["reasons"]
            )
            rec.append_activity(
                "tool_execution_failed",
                summary="LIVE execution blocked",
                payload=live_gates,
                tool_id=proposal.tool_id,
            )
            blocked = simulate_execution(
                tool_id=proposal.tool_id,
                arguments=proposal.arguments,
                fingerprint=proposal.fingerprint,
                mode="DRY_RUN",
                authorization_id=auth.authorization_id,
                proposal=proposal.parsed_proposal,
                rationale=proposal.rationale,
            )
            blocked.status = "BLOCKED"
            blocked.is_simulation = True
            blocked.scanners_executed = False
            blocked.error = rec.stop_reason
            blocked.stderr = f"[BLOCKED] {rec.stop_reason}"
            sess.executions.append(blocked)
            proposal.status = "EXECUTED"
            proposal.execution_id = blocked.execution_id
            return {
                "ok": False,
                "error": rec.stop_reason,
                "gates": live_gates,
                "scanners_executed": False,
                "assessment": rec.to_status(),
            }

    rec.status = "RUNNING"
    rec.ooda_stage = "TOOL_EXECUTION"
    is_live = rec.mode == "LIVE"
    rec.append_activity(
        "tool_execution_started",
        summary=f"Starting {rec.mode} execution of {proposal.tool_id}",
        payload={
            "mode": rec.mode,
            "is_simulation": not is_live,
            "timeout_seconds": timeout,
            "attribution": proposal.attribution,
        },
        tool_id=proposal.tool_id,
    )
    t0 = time.monotonic()

    if is_live:
        # Phase 8.16: re-validate proposal args immediately before LIVE (fail closed)
        pre_live = validate_autonomous_proposal(
            tool_id=proposal.tool_id,
            arguments=proposal.arguments,
            session_policy=sess.session_policy,
        )
        if not pre_live["ok"]:
            rec.status = "BLOCKED"
            rec.stop_reason = "pre_live_validation_failed"
            rec.append_activity(
                "tool_execution_failed",
                summary="LIVE blocked — proposal failed strict validation",
                payload=pre_live,
                tool_id=proposal.tool_id,
            )
            return {
                "ok": False,
                "error": "pre_live_validation_failed",
                "reasons": pre_live["reasons"],
                "scanners_executed": False,
                "assessment": rec.to_status(),
            }
        # Milestone A — real ToolExecutionService subprocess + CAS
        execution = execute_live_tool(
            tool_id=proposal.tool_id,
            arguments=pre_live["normalized_arguments"],
            fingerprint=proposal.fingerprint,
            authorization=auth,
            assessment_id=rec.assessment_id,
            proposal=proposal.parsed_proposal,
            rationale=proposal.rationale,
            obs_root=rec.obs_root,
            timeout_seconds=timeout,
            cancel_check=lambda: rec.cancel_requested,
        )
        if execution.registry_arguments is not None:
            rec.append_activity(
                "live_argument_mapping",
                summary=f"Mapped proposal → registry_args ({execution.mapping_reason})",
                payload={
                    "proposal_arguments": proposal.arguments,
                    "registry_arguments": execution.registry_arguments,
                    "mapping_reason": execution.mapping_reason,
                },
                tool_id=proposal.tool_id,
            )
    else:
        execution = simulate_execution(
            tool_id=proposal.tool_id,
            arguments=proposal.arguments,
            fingerprint=proposal.fingerprint,
            mode="DRY_RUN",
            authorization_id=auth.authorization_id,
            proposal=proposal.parsed_proposal,
            rationale=proposal.rationale,
        )
        if sess.session_policy.get("force_timeout_tool") == proposal.tool_id:
            execution.status = "TIMEOUT"
            execution.exit_code = -1
            execution.error = "tool_timeout"
            execution.stderr = f"[TIMEOUT] exceeded {timeout}s"
        if sess.session_policy.get("force_fail_tool") == proposal.tool_id:
            execution.status = "FAILED"
            execution.exit_code = 1
            execution.error = "partial_execution_failure"
            execution.stderr = "[FAILED] forced partial failure"
        elapsed = time.monotonic() - t0
        if elapsed > timeout and execution.status not in {"TIMEOUT", "FAILED", "BLOCKED"}:
            execution.status = "TIMEOUT"
            execution.error = "tool_timeout"

    sess.executions.append(execution)
    sess.invocations_used += 1
    auth.invocations_used = int(getattr(auth, "invocations_used", 0) or 0) + 1
    sess.fingerprints_used[proposal.fingerprint] = (
        sess.fingerprints_used.get(proposal.fingerprint, 0) + 1
    )
    proposal.status = "EXECUTED"
    proposal.execution_id = execution.execution_id
    rec.scanners_executed = rec.scanners_executed or execution.scanners_executed

    rec.append_activity(
        "tool_execution_completed"
        if execution.status in {"DRY_RUN_SIMULATED", "COMPLETED"}
        else "tool_execution_failed",
        summary=f"Execution {execution.status} exit={execution.exit_code}",
        payload={
            "execution_id": execution.execution_id,
            "status": execution.status,
            "exit_code": execution.exit_code,
            "scanners_executed": execution.scanners_executed,
            "is_simulation": execution.is_simulation,
            "error": execution.error,
            "observation_id": execution.observation_id,
            "artifact_sha256": execution.artifact_sha256,
        },
        tool_id=proposal.tool_id,
    )

    # CAS dual-write for simulations; LIVE re-verify at assessment layer (8.15/8.16 GAP)
    if execution.is_simulation or not execution.observation_id:
        cas = dual_write_execution(
            rec,
            execution_id=execution.execution_id,
            tool_id=execution.tool_id,
            stdout=execution.stdout,
            stderr=execution.stderr,
            exit_code=execution.exit_code,
            is_simulation=execution.is_simulation,
            artifact_sha256=execution.artifact_sha256,
            observation_id=execution.observation_id,
            arguments=execution.arguments,
            authorization_id=execution.authorization_id,
        )
    else:
        cas = {
            "ok": True,
            "observation_id": execution.observation_id,
            "artifact_sha256": execution.artifact_sha256,
            "status": "SUCCESS",
            "is_mock": False,
            "source": "tool_registry_v1_capture",
            "assessment_layer_verified": False,
        }
        if rec.obs_root and execution.artifact_sha256:
            try:
                from research.observation_layer_v1.service import ObservationLayerService

                svc = ObservationLayerService(root=Path(rec.obs_root))
                # Prefer verify by observation when possible
                verified = False
                verify_payload: dict[str, Any] = {}
                if execution.observation_id:
                    try:
                        obs, _data = svc.get_artifact_for_observation(
                            execution.observation_id, verify=True
                        )
                        verified = obs.artifact_sha256 == execution.artifact_sha256
                        verify_payload = {
                            "observation_id": execution.observation_id,
                            "obs_sha": obs.artifact_sha256,
                            "declared_sha": execution.artifact_sha256,
                        }
                    except Exception as exc:  # noqa: BLE001
                        verify_payload = {"error": str(exc)[:240]}
                cas["assessment_layer_verified"] = verified
                cas["verify_payload"] = verify_payload
                if not verified:
                    cas["ok"] = False
                    cas["status"] = "ASSESSMENT_LAYER_VERIFY_FAILED"
                    cas["errors"] = ["live_cas_reverify_failed"]
                    rec.append_activity(
                        "cas_integrity_warning",
                        summary="LIVE CAS assessment-layer verify failed or incomplete",
                        payload=cas,
                        tool_id=execution.tool_id,
                    )
            except Exception as exc:  # noqa: BLE001
                cas["ok"] = False
                cas["status"] = "ASSESSMENT_LAYER_VERIFY_ERROR"
                cas["errors"] = [str(exc)[:240]]
        rec.cas_receipts.append(cas)
        rec.append_activity(
            "observation_stored",
            summary=f"LIVE CAS capture for {execution.tool_id}",
            payload=cas,
            tool_id=execution.tool_id,
        )

    # Milestone C — full evidence intelligence chain
    pipeline = run_evidence_intelligence_chain(rec, execution, cas_receipt=cas)
    finding_obj = pipeline["finding"]

    # Milestone B — bounded replan decision from evidence gaps
    rec.ooda_stage = "RESULT_EVALUATION"
    rec.iterations += 1
    gaps = (pipeline.get("evidence_pack") or {}).get("evidence_gaps") or []
    budget = sess.budget_remaining()
    replan = {
        "continue": budget["invocations_remaining"] > 0 and bool(gaps),
        "gaps": gaps,
        "iterations": rec.iterations,
        "invocations_used": sess.invocations_used,
        "replan_count": sess.replan_count,
        "budget": budget,
        "attribution_policy": "FROZEN_TYPED_PROPOSAL_primary",
        "deterministic_is_last_resort_only": True,
    }
    rec.append_activity(
        "bounded_replan" if replan["continue"] else "replanning_decision",
        summary=(
            "Evidence gaps remain — next propose uses FROZEN typed planner"
            if replan["continue"]
            else "No further gaps or budget exhausted"
        ),
        payload=replan,
        record_kind="DERIVED_SUMMARY",
    )

    return {
        "ok": execution.status in {"DRY_RUN_SIMULATED", "COMPLETED"},
        "execution_id": execution.execution_id,
        "cas": cas,
        "finding": finding_obj,
        "pipeline": pipeline,
        "replan": replan,
        "scanners_executed": execution.scanners_executed,
        "gpu_inference": rec.gpu_inference,
        "gates": live_gates,
        "assessment": rec.to_status(),
    }


def run_dry_end_to_end(assessment_id: str) -> dict[str, Any]:
    """Bounded loop: propose → (auto)approve → execute until stop.

    DRY_RUN / MOCK only. LIVE assessments are not auto-run.
    """
    rec = ASSESSMENT_STORE.get(assessment_id)
    if not rec:
        return {"ok": False, "error": "assessment_not_found"}
    if rec.mode == "LIVE":
        rec.status = "BLOCKED"
        rec.stop_reason = "live_requires_manual_per_action_approval"
        return {
            "ok": False,
            "error": "live_requires_manual_per_action_approval",
            "assessment": rec.to_status(),
            "scanners_executed": False,
        }

    sess = rec.auto_session()
    if not sess or not sess.authorization:
        return {"ok": False, "error": "authorization_required"}

    results: list[dict[str, Any]] = []
    while rec.iterations < rec.max_iterations:
        if rec.cancel_requested:
            rec.status = "CANCELLED"
            rec.stop_reason = "cancelled_by_operator"
            rec.append_activity("assessment_cancelled", summary="Cancelled by operator")
            break
        if sess.budget_remaining()["invocations_remaining"] <= 0:
            rec.stop_reason = "invocation_budget_exhausted"
            break

        prop = propose_next(assessment_id)
        if not prop.get("ok"):
            break
        if prop.get("proposal") is None:
            break
        proposal_id = prop["proposal"]["proposal_id"]
        if rec.auto_approve_dry_run:
            appr = approve_action(assessment_id, proposal_id)
            if not appr.get("ok"):
                results.append(appr)
                break
        else:
            rec.status = "WAITING_APPROVAL"
            break

        exe = execute_approved(assessment_id, proposal_id)
        results.append(exe)
        if not exe.get("ok") and exe.get("error") in {
            "duplicate_execution_blocked",
            "invocation_budget_exhausted",
            "cancelled",
        }:
            break
        # Continue while budget remains
        sess = rec.auto_session()
        if not sess:
            break

    if rec.status not in {"CANCELLED", "BLOCKED", "WAITING_APPROVAL"}:
        rec.status = "COMPLETED"
        rec.ooda_stage = "COMPLETED"
        rec.stop_reason = rec.stop_reason or "completed"
        rec.final_report = build_final_report(rec)
        rec.append_activity(
            "assessment_completed",
            summary=f"Assessment completed stop={rec.stop_reason}",
            payload={"n_results": len(results), "scanners_executed": False},
        )

    return {
        "ok": rec.status == "COMPLETED",
        "assessment": rec.to_status(),
        "results": results,
        "final_report": rec.final_report,
        "scanners_executed": False,
        "gpu_inference": False,
    }


def cancel_assessment(assessment_id: str) -> dict[str, Any]:
    rec = ASSESSMENT_STORE.get(assessment_id)
    if not rec:
        return {"ok": False, "error": "assessment_not_found"}
    rec.cancel_requested = True
    rec.status = "CANCELLED"
    rec.stop_reason = "cancelled_by_operator"
    auto_agent.cancel(rec.session_id)
    rec.append_activity("assessment_cancelled", summary="Cancelled by operator")
    return {"ok": True, "assessment": rec.to_status()}


def review_finding(
    assessment_id: str,
    finding_id: str,
    *,
    decision: str,
    reviewer_id: str,
    note: str = "",
) -> dict[str, Any]:
    rec = ASSESSMENT_STORE.get(assessment_id)
    if not rec:
        return {"ok": False, "error": "assessment_not_found"}
    rec.milestones_enabled["D_human_validation"] = True
    return submit_human_review(
        rec, finding_id, decision=decision, reviewer_id=reviewer_id, note=note
    )


def dual_review_finding(
    assessment_id: str,
    finding_id: str,
    *,
    decision: str,
    reviewer_id: str,
    note: str = "",
) -> dict[str, Any]:
    rec = ASSESSMENT_STORE.get(assessment_id)
    if not rec:
        return {"ok": False, "error": "assessment_not_found"}
    rec.milestones_enabled["D_human_validation"] = True
    return submit_dual_review(
        rec, finding_id, decision=decision, reviewer_id=reviewer_id, note=note
    )


def adjudicate_finding(
    assessment_id: str,
    finding_id: str,
    *,
    decision: str,
    adjudicator_id: str,
    note: str = "",
) -> dict[str, Any]:
    rec = ASSESSMENT_STORE.get(assessment_id)
    if not rec:
        return {"ok": False, "error": "assessment_not_found"}
    return adjudicate(
        rec,
        finding_id,
        adjudicator_id=adjudicator_id,
        decision=decision,
        note=note,
    )
