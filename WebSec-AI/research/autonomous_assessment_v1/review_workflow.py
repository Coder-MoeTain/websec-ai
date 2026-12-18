"""Milestone D — Human validation workflow (single + dual reviewer)."""

from __future__ import annotations

from typing import Any

from research.autonomous_assessment_v1.assessment import AssessmentRecord
from research.autonomous_assessment_v1.states import VerificationState, assert_transition
from research.autonomous_assessment_v1.verification import (
    enqueue_human_review,
    human_review_decision,
)
from research.autonomous_execution_v1.events import utc_now


def queue_pending_reviews(assessment: AssessmentRecord) -> dict[str, Any]:
    queued = 0
    for f in assessment.findings:
        if f.duplicate_of:
            continue
        if f.verification_state == VerificationState.HUMAN_REVIEW_REQUIRED.value:
            out = enqueue_human_review(assessment, f)
            if out.get("ok") and not out.get("already_queued"):
                queued += 1
    return {
        "ok": True,
        "queued": queued,
        "pending": [
            r for r in assessment.review_queue if r.get("status") == "PENDING"
        ],
    }


def submit_human_review(
    assessment: AssessmentRecord,
    finding_id: str,
    *,
    decision: str,
    reviewer_id: str,
    note: str = "",
) -> dict[str, Any]:
    """First (or only) human review — CONFIRMED/REJECTED require human_reviewer actor."""
    return human_review_decision(
        assessment,
        finding_id,
        decision=decision,
        reviewer_id=reviewer_id,
        note=note,
    )


def submit_dual_review(
    assessment: AssessmentRecord,
    finding_id: str,
    *,
    reviewer_id: str,
    decision: str,
    note: str = "",
) -> dict[str, Any]:
    """Record a second independent human vote without auto-confirming on disagreement."""
    if decision not in {"confirm", "reject"}:
        return {"ok": False, "error": "invalid_decision"}
    finding = next((f for f in assessment.findings if f.finding_id == finding_id), None)
    if finding is None:
        return {"ok": False, "error": "finding_not_found"}

    vote = {
        "finding_id": finding_id,
        "reviewer_id": reviewer_id,
        "decision": decision,
        "note": note,
        "voted_at": utc_now(),
    }
    assessment.dual_reviews.append(vote)

    votes = [v for v in assessment.dual_reviews if v["finding_id"] == finding_id]
    assessment.append_activity(
        "dual_review_vote",
        summary=f"Dual review vote by {reviewer_id}: {decision}",
        payload=vote,
    )

    if len(votes) < 2:
        return {"ok": True, "votes": votes, "agreement": None, "resolved": False}

    decisions = {v["decision"] for v in votes[-2:]}
    if len(decisions) == 1:
        # Agreement → apply via human_review_decision
        applied = human_review_decision(
            assessment,
            finding_id,
            decision=next(iter(decisions)),
            reviewer_id=f"dual:{votes[-2]['reviewer_id']}+{votes[-1]['reviewer_id']}",
            note=f"dual_agreement:{note}",
        )
        return {
            "ok": applied.get("ok", False),
            "votes": votes,
            "agreement": True,
            "resolved": True,
            "finding": applied.get("finding"),
        }

    # Disagreement → force HUMAN_REVIEW_REQUIRED / adjudication pending
    try:
        src = VerificationState(finding.verification_state)
        if src != VerificationState.HUMAN_REVIEW_REQUIRED:
            # leave state; mark adjudication needed
            pass
    except ValueError:
        pass
    finding.evidence_notes.append("dual_review_disagreement_needs_adjudication")
    assessment.append_activity(
        "dual_review_disagreement",
        summary=f"Disagreement on {finding_id}; adjudication required",
        payload={"votes": votes[-2:]},
    )
    return {
        "ok": True,
        "votes": votes,
        "agreement": False,
        "resolved": False,
        "needs_adjudication": True,
    }


def adjudicate(
    assessment: AssessmentRecord,
    finding_id: str,
    *,
    adjudicator_id: str,
    decision: str,
    note: str = "",
) -> dict[str, Any]:
    """Final human adjudicator — only path that may set HUMAN_CONFIRMED after disagreement."""
    if decision not in {"confirm", "reject"}:
        return {"ok": False, "error": "invalid_decision"}
    finding = next((f for f in assessment.findings if f.finding_id == finding_id), None)
    if finding is None:
        return {"ok": False, "error": "finding_not_found"}

    # Ensure we can transition: move to HUMAN_REVIEW_REQUIRED if needed
    if finding.verification_state not in {
        VerificationState.HUMAN_REVIEW_REQUIRED.value,
        VerificationState.CORROBORATED.value,
        VerificationState.EVIDENCE_SUPPORTED.value,
        VerificationState.CANDIDATE.value,
    }:
        return {"ok": False, "error": f"cannot_adjudicate_from:{finding.verification_state}"}

    if finding.verification_state != VerificationState.HUMAN_REVIEW_REQUIRED.value:
        try:
            assert_transition(
                finding.verification_state,
                VerificationState.HUMAN_REVIEW_REQUIRED,
                actor="human_reviewer",
            )
            finding.verification_state = VerificationState.HUMAN_REVIEW_REQUIRED.value
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

    applied = human_review_decision(
        assessment,
        finding_id,
        decision=decision,
        reviewer_id=f"adjudicator:{adjudicator_id}",
        note=f"adjudication:{note}",
    )
    assessment.append_activity(
        "adjudication_completed",
        summary=f"Adjudicator {adjudicator_id} → {decision}",
        payload={"finding_id": finding_id, "decision": decision},
    )
    return applied
