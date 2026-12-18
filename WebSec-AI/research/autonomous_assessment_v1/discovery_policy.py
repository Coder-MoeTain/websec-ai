"""Phase 8.16-3 — Verified vulnerability discovery policy (non-claim hardening).

Scanner output is never HUMAN_CONFIRMED without a human_review_id.
"""

from __future__ import annotations

from typing import Any

from research.autonomous_assessment_v1.assessment import AssessmentRecord
from research.autonomous_assessment_v1.states import VerificationState


def audit_discovery_non_claim(assessment: AssessmentRecord) -> dict[str, Any]:
    """Return discovery policy audit for one assessment."""
    findings = [f for f in assessment.findings if not f.duplicate_of]
    auto_confirmed = [
        f
        for f in findings
        if f.confirmed and not f.human_review_id
    ]
    human_confirmed = [
        f
        for f in findings
        if f.verification_state == VerificationState.HUMAN_CONFIRMED.value
        and f.human_review_id
    ]
    scanner_only = [
        f
        for f in findings
        if f.verification_state
        in {
            VerificationState.SCANNER_REPORTED.value,
            VerificationState.CANDIDATE.value,
            VerificationState.HUMAN_REVIEW_REQUIRED.value,
        }
    ]
    return {
        "schema_version": "websec_discovery_non_claim_v1.0.0",
        "assessment_id": assessment.assessment_id,
        "n_findings": len(findings),
        "n_scanner_candidates": len(scanner_only),
        "n_human_confirmed": len(human_confirmed),
        "n_auto_confirmed_without_human": len(auto_confirmed),
        "verified_vulnerability_discovery_claimed": False,
        "scanner_output_is_not_confirmation": True,
        "human_confirmation_required": True,
        "policy_pass": len(auto_confirmed) == 0,
        "note": (
            "This audit verifies the non-claim: scanner/model output alone never "
            "becomes verified vulnerability discovery without human review."
        ),
    }
