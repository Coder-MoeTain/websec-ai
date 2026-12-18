"""Phase 8.16-1 — Trustworthy OODA evidence helpers (lab / offline-first).

Does not claim fully autonomous verified discovery.
Produces an auditable OODA stage checklist from an assessment activity log.
"""

from __future__ import annotations

from typing import Any

from research.autonomous_assessment_v1.assessment import AssessmentRecord

REQUIRED_OODA_EVENTS = (
    "parsed_proposal",
    "schema_validation",
    "policy_decision",
    "proposal_awaiting_approval",
    "tool_execution_started",
    "tool_execution_completed",  # or failed
    "pipeline.raw_output",
    "pipeline.verification",
    "bounded_replan",  # or replanning_decision
)


def evaluate_ooda_trust(assessment: AssessmentRecord) -> dict[str, Any]:
    """Score presence of OODA audit events. Never auto-confirms findings."""
    events = [a.get("event_type") for a in assessment.activity]
    present = set(events)

    def _has_exec_terminal() -> bool:
        return "tool_execution_completed" in present or "tool_execution_failed" in present

    def _has_replan() -> bool:
        return "bounded_replan" in present or "replanning_decision" in present

    checks = {
        "propose_parsed": "parsed_proposal" in present,
        "schema_validated": "schema_validation" in present,
        "policy_decided": "policy_decision" in present,
        "awaiting_or_auto_approval": "proposal_awaiting_approval" in present
        or "tool_execution_started" in present,
        "execution_terminal_event": _has_exec_terminal(),
        "evidence_pipeline_ran": any(str(e).startswith("pipeline.") for e in events),
        "replan_recorded": _has_replan(),
        "no_auto_confirmed_findings": all(
            not f.confirmed or bool(f.human_review_id) for f in assessment.findings
        ),
    }
    n_ok = sum(1 for v in checks.values() if v)
    return {
        "schema_version": "websec_ooda_trust_checklist_v1.0.0",
        "assessment_id": assessment.assessment_id,
        "checks": checks,
        "n_pass": n_ok,
        "n_total": len(checks),
        "trust_score": n_ok / len(checks) if checks else 0.0,
        "fully_autonomous_verified": False,  # explicit non-claim
        "note": (
            "Checklist measures auditability of the OODA loop on lab/DRY_RUN evidence. "
            "Does not prove production-ready full autonomy or verified vuln discovery."
        ),
        "confirmed_any": any(f.confirmed for f in assessment.findings),
        "human_only_confirmed_rule": True,
    }
