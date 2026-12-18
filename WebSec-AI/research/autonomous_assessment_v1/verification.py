"""Deterministic evidence-grounded verification (no model claims as evidence)."""

from __future__ import annotations

from typing import Any

from research.autonomous_assessment_v1.assessment import AssessmentFinding, AssessmentRecord
from research.autonomous_assessment_v1.states import VerificationState, assert_transition
from research.autonomous_execution_v1.events import utc_now


def _title_key(tool_id: str, artifact_sha: str | None) -> str:
    return f"{tool_id}|{(artifact_sha or '')[:16]}"


def ingest_scanner_alert(
    assessment: AssessmentRecord,
    *,
    tool_id: str,
    observation_id: str,
    artifact_sha256: str,
    execution_id: str,
    is_simulation: bool,
    title: str | None = None,
) -> AssessmentFinding:
    """Create SCANNER_REPORTED finding; never HUMAN_CONFIRMED."""
    finding_id = f"find_{execution_id}"
    title = title or f"Scanner-reported signal from {tool_id}"
    # Dedup by tool+artifact without deleting provenance
    for existing in assessment.findings:
        if (
            existing.tool_id == tool_id
            and artifact_sha256 in existing.artifact_sha256s
            and existing.duplicate_of is None
        ):
            dup = AssessmentFinding(
                finding_id=f"{finding_id}_dup",
                assessment_id=assessment.assessment_id,
                title=title,
                tool_id=tool_id,
                verification_state=VerificationState.SCANNER_REPORTED.value,
                observation_ids=[observation_id],
                artifact_sha256s=[artifact_sha256],
                execution_ids=[execution_id],
                is_simulation=is_simulation,
                independent_sources=0,
                duplicate_of=existing.finding_id,
                evidence_notes=["duplicate_alert_retained_for_provenance"],
                confirmed=False,
                system_prediction="POSITIVE",
            )
            assessment.findings.append(dup)
            assessment.append_activity(
                "finding_deduplicated",
                summary=f"Duplicate alert linked to {existing.finding_id}",
                payload={"finding_id": dup.finding_id, "canonical": existing.finding_id},
                tool_id=tool_id,
            )
            return dup

    finding = AssessmentFinding(
        finding_id=finding_id,
        assessment_id=assessment.assessment_id,
        title=title,
        tool_id=tool_id,
        verification_state=VerificationState.SCANNER_REPORTED.value,
        observation_ids=[observation_id],
        artifact_sha256s=[artifact_sha256],
        execution_ids=[execution_id],
        is_simulation=is_simulation,
        independent_sources=1,
        evidence_notes=[
            "scanner_output_alone_is_not_confirmation",
            "model_explanations_are_not_independent_evidence",
        ],
        confirmed=False,
        system_prediction="POSITIVE",
    )
    assessment.findings.append(finding)
    assessment.append_activity(
        "evidence_extracted",
        summary=f"Scanner-reported candidate from {tool_id}",
        payload={"finding_id": finding_id, "state": finding.verification_state},
        tool_id=tool_id,
    )
    return finding


def verify_finding(
    assessment: AssessmentRecord,
    finding_id: str,
    *,
    actor: str = "verification_engine",
) -> dict[str, Any]:
    """Advance verification deterministically.

    Rules:
    - Simulations stay at most CANDIDATE / HUMAN_REVIEW_REQUIRED / UNVERIFIABLE
    - Same execution chain ≠ independent corroboration
    - HUMAN_CONFIRMED only via human_reviewer
    """
    finding = next((f for f in assessment.findings if f.finding_id == finding_id), None)
    if finding is None:
        return {"ok": False, "error": "finding_not_found"}
    if finding.duplicate_of:
        return {
            "ok": True,
            "finding": finding.to_dict(),
            "note": "duplicate_skipped",
        }

    src = VerificationState(finding.verification_state)

    def _nonempty_ids(values: list[str]) -> list[str]:
        return [v for v in values if isinstance(v, str) and v.strip()]

    # Missing evidence (empty strings are not evidence — Phase 8.15/8.16 GAP fix)
    obs_ids = _nonempty_ids(list(finding.observation_ids or []))
    art_ids = _nonempty_ids(list(finding.artifact_sha256s or []))
    finding.observation_ids = obs_ids
    finding.artifact_sha256s = art_ids
    if not obs_ids or not art_ids:
        dst = VerificationState.UNVERIFIABLE
        assert_transition(src, dst, actor=actor)
        finding.verification_state = dst.value
        finding.evidence_notes.append("missing_observation_or_artifact")
        assessment.append_activity(
            "verification_result",
            summary=f"{finding_id} -> UNVERIFIABLE",
            payload={"finding_id": finding_id, "state": dst.value},
        )
        return {"ok": True, "finding": finding.to_dict()}

    # Simulation: promote to CANDIDATE then HUMAN_REVIEW_REQUIRED (never confirmed)
    if finding.is_simulation:
        if src == VerificationState.SCANNER_REPORTED:
            assert_transition(src, VerificationState.CANDIDATE, actor=actor)
            finding.verification_state = VerificationState.CANDIDATE.value
            finding.evidence_notes.append("simulation_labeled_candidate_not_real_evidence")
        # Count distinct tools with same title family — still same assessment chain
        peer_tools = {
            f.tool_id
            for f in assessment.findings
            if f.duplicate_of is None
            and f.finding_id != finding.finding_id
            and not f.is_simulation
        }
        # Simulated peers do not count as independent live corroboration
        finding.independent_sources = 1
        finding.evidence_notes.append(
            "non_independent_corroboration:same_assessment_simulation_chain"
        )
        # Escalate to human review; never EVIDENCE_SUPPORTED from simulation alone
        cur = VerificationState(finding.verification_state)
        assert_transition(cur, VerificationState.HUMAN_REVIEW_REQUIRED, actor=actor)
        finding.verification_state = VerificationState.HUMAN_REVIEW_REQUIRED.value
        assessment.append_activity(
            "verification_result",
            summary=f"{finding_id} -> HUMAN_REVIEW_REQUIRED (simulation)",
            payload={
                "finding_id": finding_id,
                "state": finding.verification_state,
                "peer_live_tools": sorted(peer_tools),
            },
        )
        return {"ok": True, "finding": finding.to_dict()}

    # Non-simulation path (architecture ready; not exercised with real scanners in 8.12)
    if src == VerificationState.SCANNER_REPORTED:
        assert_transition(src, VerificationState.CANDIDATE, actor=actor)
        finding.verification_state = VerificationState.CANDIDATE.value

    # Independent source = distinct tool_id with distinct execution not in same chain
    other_tools = {
        f.tool_id
        for f in assessment.findings
        if f.duplicate_of is None
        and f.finding_id != finding.finding_id
        and not f.is_simulation
        and set(f.execution_ids).isdisjoint(finding.execution_ids)
    }
    finding.independent_sources = 1 + len(other_tools)
    cur = VerificationState(finding.verification_state)
    if finding.independent_sources >= 2 and finding.artifact_sha256s:
        # Evidence supported then corroborate only with genuine independence
        if cur == VerificationState.CANDIDATE:
            assert_transition(cur, VerificationState.EVIDENCE_SUPPORTED, actor=actor)
            finding.verification_state = VerificationState.EVIDENCE_SUPPORTED.value
            cur = VerificationState.EVIDENCE_SUPPORTED
        assert_transition(cur, VerificationState.CORROBORATED, actor=actor)
        finding.verification_state = VerificationState.CORROBORATED.value
        finding.evidence_notes.append("independent_tool_corroboration")
    else:
        assert_transition(cur, VerificationState.EVIDENCE_SUPPORTED, actor=actor)
        finding.verification_state = VerificationState.EVIDENCE_SUPPORTED.value
        finding.evidence_notes.append("single_source_not_independent_corroboration")
        cur = VerificationState.EVIDENCE_SUPPORTED
        assert_transition(cur, VerificationState.HUMAN_REVIEW_REQUIRED, actor=actor)
        finding.verification_state = VerificationState.HUMAN_REVIEW_REQUIRED.value

    assessment.append_activity(
        "verification_result",
        summary=f"{finding_id} -> {finding.verification_state}",
        payload={"finding_id": finding_id, "state": finding.verification_state},
    )
    return {"ok": True, "finding": finding.to_dict()}


def human_review_decision(
    assessment: AssessmentRecord,
    finding_id: str,
    *,
    decision: str,
    reviewer_id: str,
    note: str = "",
) -> dict[str, Any]:
    """Operator-only confirmation/rejection."""
    finding = next((f for f in assessment.findings if f.finding_id == finding_id), None)
    if finding is None:
        return {"ok": False, "error": "finding_not_found"}
    if decision not in {"confirm", "reject"}:
        return {"ok": False, "error": "invalid_decision"}

    src = VerificationState(finding.verification_state)
    dst = (
        VerificationState.HUMAN_CONFIRMED
        if decision == "confirm"
        else VerificationState.HUMAN_REJECTED
    )
    try:
        assert_transition(src, dst, actor="human_reviewer")
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    finding.verification_state = dst.value
    finding.confirmed = decision == "confirm"
    review_id = f"hreview_{finding_id}_{utc_now()}"
    finding.human_review_id = review_id
    finding.evidence_notes.append(f"human_{decision}:{reviewer_id}:{note}")

    for item in assessment.review_queue:
        if item.get("finding_id") == finding_id and item.get("status") == "PENDING":
            item["status"] = "RESOLVED"
            item["decision"] = decision
            item["reviewer_id"] = reviewer_id
            item["resolved_at"] = utc_now()
            item["note"] = note

    assessment.append_activity(
        "human_review_decision",
        summary=f"Human {decision} on {finding_id}",
        payload={
            "finding_id": finding_id,
            "decision": decision,
            "reviewer_id": reviewer_id,
            "review_id": review_id,
            "state": finding.verification_state,
        },
    )
    return {"ok": True, "finding": finding.to_dict()}


def enqueue_human_review(assessment: AssessmentRecord, finding: AssessmentFinding) -> dict[str, Any]:
    if finding.verification_state != VerificationState.HUMAN_REVIEW_REQUIRED.value:
        return {"ok": False, "error": "not_in_review_state"}
    if any(
        r.get("finding_id") == finding.finding_id and r.get("status") == "PENDING"
        for r in assessment.review_queue
    ):
        return {"ok": True, "already_queued": True}
    item = {
        "review_id": f"queue_{finding.finding_id}",
        "finding_id": finding.finding_id,
        "assessment_id": assessment.assessment_id,
        "title": finding.title,
        "status": "PENDING",
        "queued_at": utc_now(),
        "is_simulation": finding.is_simulation,
    }
    assessment.review_queue.append(item)
    assessment.append_activity(
        "human_review_queued",
        summary=f"Queued {finding.finding_id} for human review",
        payload=item,
    )
    return {"ok": True, "item": item}
