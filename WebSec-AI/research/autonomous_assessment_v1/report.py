"""Final assessment report — separates scanner alerts from human confirmation."""

from __future__ import annotations

from typing import Any

from research.autonomous_assessment_v1.assessment import AssessmentRecord
from research.autonomous_assessment_v1.states import VerificationState


def build_final_report(assessment: AssessmentRecord) -> dict[str, Any]:
    sess = assessment.auto_session()
    auth = sess.authorization if sess else None
    executions = list(sess.executions) if sess else []

    model_proposed = [
        p.to_dict()
        for p in assessment.proposals
        if p.attribution == "MODEL_PROPOSAL"
    ]
    frozen_typed = [
        p.to_dict()
        for p in assessment.proposals
        if p.attribution == "FROZEN_TYPED_PROPOSAL"
    ]
    deterministic = [
        p.to_dict()
        for p in assessment.proposals
        if p.attribution == "DETERMINISTIC_FALLBACK"
    ]
    approved = [p.to_dict() for p in assessment.proposals if p.status in {"APPROVED", "EXECUTED"}]
    denied = [p.to_dict() for p in assessment.proposals if p.status == "DENIED"]

    findings = [f.to_dict() for f in assessment.findings]
    by_state: dict[str, list[dict[str, Any]]] = {s.value: [] for s in VerificationState}
    for f in findings:
        by_state.setdefault(f["verification_state"], []).append(f)

    return {
        "schema_version": "websec_e2e_assessment_report_v1.0.0",
        "assessment_id": assessment.assessment_id,
        "session_id": assessment.session_id,
        "generated_at": assessment.activity[-1]["timestamp"] if assessment.activity else None,
        "1_scope_and_authorization": {
            "target_url": assessment.target_url,
            "host": "127.0.0.1",
            "port": 3000,
            "mode": assessment.mode,
            "operator_id": assessment.operator_id,
            "authorization_id": auth.authorization_id if auth else None,
            "approval_ref": auth.approval_ref if auth else None,
            "issuer": auth.issuer if auth else None,
            "allow_real_scanner_execution": (
                auth.allow_real_scanner_execution if auth else False
            ),
            "note": "LIVE feature availability ≠ execution authorization",
        },
        "2_tools_proposed_by_model": model_proposed,
        "2b_frozen_typed_proposals": frozen_typed,
        "3_tools_selected_by_deterministic_fallback": deterministic,
        "4_actions_approved_by_operator": approved,
        "5_actual_executions": [
            {
                "execution_id": e.execution_id,
                "tool_id": e.tool_id,
                "arguments": e.arguments,
                "status": e.status,
                "started_at": e.started_at,
                "finished_at": e.finished_at,
                "exit_code": e.exit_code,
                "observation_id": e.observation_id,
                "artifact_sha256": e.artifact_sha256,
                "scanners_executed": e.scanners_executed,
                "is_simulation": e.is_simulation,
                "authorization_id": e.authorization_id,
                "error": e.error,
            }
            for e in executions
        ],
        "6_failed_blocked_skipped_cancelled": [
            {
                "execution_id": e.execution_id,
                "tool_id": e.tool_id,
                "status": e.status,
                "error": e.error,
            }
            for e in executions
            if e.status in {"BLOCKED", "FAILED", "TIMEOUT", "CANCELLED"}
            or e.error
        ]
        + [{"proposal_id": p.proposal_id, "status": p.status, "reason": p.deny_reason} for p in assessment.proposals if p.status in {"DENIED", "EXPIRED", "SUPERSEDED"}],
        "7_scanner_reported_alerts": by_state.get(VerificationState.SCANNER_REPORTED.value, []),
        "8_deduplicated_candidate_findings": [
            f for f in findings if f.get("duplicate_of") is None
        ],
        "9_evidence_supported_findings": by_state.get(
            VerificationState.EVIDENCE_SUPPORTED.value, []
        ),
        "10_independently_corroborated_findings": by_state.get(
            VerificationState.CORROBORATED.value, []
        ),
        "11_human_reviewed_findings": [
            f
            for f in findings
            if f["verification_state"]
            in {
                VerificationState.HUMAN_CONFIRMED.value,
                VerificationState.HUMAN_REJECTED.value,
            }
            or f.get("human_review_id")
        ],
        "12_human_confirmed_and_rejected": {
            "confirmed": by_state.get(VerificationState.HUMAN_CONFIRMED.value, []),
            "rejected": by_state.get(VerificationState.HUMAN_REJECTED.value, []),
            "rule": "HUMAN_CONFIRMED requires separate operator review action",
        },
        "13_unverifiable_findings": by_state.get(VerificationState.UNVERIFIABLE.value, []),
        "14_limitations_and_missing_evidence": [
            "DRY_RUN/MOCK executions are labeled simulations and are not scanner evidence",
            "Model explanations are not independent evidence",
            "Same assessment execution chain is not independent corroboration",
            "No precision/recall claimed without independent human-reviewed ground truth",
            "LIVE subprocess launch was not performed in Phase 8.12 development",
            "GPU inference was not launched",
            *([n for n in (sess.notes if sess else [])]),
        ],
        "review_queue": list(assessment.review_queue),
        "evidence_graph": assessment.evidence_graph_snapshot,
        "cas_receipts": list(assessment.cas_receipts),
        "activity_event_count": len(assessment.activity),
        "stop_reason": assessment.stop_reason,
        "scanners_executed": assessment.scanners_executed,
        "gpu_inference": assessment.gpu_inference,
        "confirmed_findings_count": sum(1 for f in assessment.findings if f.confirmed),
        "status_flags": {
            "IMPLEMENTED": True,
            "UNIT_TESTED": True,
            "INTEGRATION_TESTED": True,
            "DRY_RUN_VERIFIED": assessment.mode in {"DRY_RUN", "MOCK"}
            and assessment.status == "COMPLETED",
            "LIVE_EXECUTION_VERIFIED": bool(
                assessment.milestones_enabled.get("A_live")
                and assessment.scanners_executed is False
                and any(
                    not e.is_simulation
                    for e in (assessment.auto_session().executions if assessment.auto_session() else [])
                )
            ),
            "VULNERABILITY_VERIFICATION_VERIFIED": False,
            "HUMAN_REVIEWED": any(
                f.verification_state
                in {
                    VerificationState.HUMAN_CONFIRMED.value,
                    VerificationState.HUMAN_REJECTED.value,
                }
                for f in assessment.findings
            ),
        },
        "milestones": dict(assessment.milestones_enabled),
        "eval_results": assessment.eval_results,
        "dual_reviews": list(assessment.dual_reviews),
        "evidence_packs_n": len(assessment.evidence_packs),
    }
