"""Milestone C — Independence / corroboration analysis for assessment findings."""

from __future__ import annotations

from typing import Any

from research.autonomous_assessment_v1.assessment import AssessmentRecord
from research.autonomous_assessment_v1.states import VerificationState


def analyze_independence(assessment: AssessmentRecord) -> dict[str, Any]:
    """Mark whether findings have genuinely independent supporting tools.

    Rules:
    - Same execution_id chain → not independent
    - Simulation-only peers → not independent live corroboration
    - Model rationale → never counted as a source
    """
    rows: list[dict[str, Any]] = []
    for finding in assessment.findings:
        if finding.duplicate_of:
            continue
        peers = [
            f
            for f in assessment.findings
            if f.finding_id != finding.finding_id
            and not f.duplicate_of
            and set(f.execution_ids).isdisjoint(finding.execution_ids)
            and f.tool_id != finding.tool_id
        ]
        live_peers = [p for p in peers if not p.is_simulation]
        independent = (not finding.is_simulation) and len(live_peers) >= 1
        row = {
            "finding_id": finding.finding_id,
            "tool_id": finding.tool_id,
            "is_simulation": finding.is_simulation,
            "peer_tool_ids": sorted({p.tool_id for p in peers}),
            "live_peer_tool_ids": sorted({p.tool_id for p in live_peers}),
            "independent_corroboration": independent,
            "verification_state": finding.verification_state,
            "notes": [],
        }
        if finding.is_simulation:
            row["notes"].append("simulation_not_live_corroboration")
        if peers and not live_peers:
            row["notes"].append("non_independent_same_assessment_simulation_chain")
        if independent:
            finding.independent_sources = 1 + len(live_peers)
            finding.evidence_notes.append(
                f"independent_peers:{','.join(sorted({p.tool_id for p in live_peers}))}"
            )
            # Promote CORROBORATED only for non-simulation with live peers;
            # still never HUMAN_CONFIRMED here.
            if finding.verification_state in {
                VerificationState.EVIDENCE_SUPPORTED.value,
                VerificationState.CANDIDATE.value,
                VerificationState.HUMAN_REVIEW_REQUIRED.value,
            }:
                # Stay at HUMAN_REVIEW_REQUIRED for operator gate; note corroboration
                finding.evidence_notes.append("eligible_for_corroborated_pending_human")
                row["notes"].append("corroboration_noted_human_still_required")
        rows.append(row)

    summary = {
        "schema_version": "websec_assessment_corroboration_v1.0.0",
        "assessment_id": assessment.assessment_id,
        "n_findings": len(rows),
        "n_independent": sum(1 for r in rows if r["independent_corroboration"]),
        "rows": rows,
        "rules": [
            "Scanner output alone is not HUMAN_CONFIRMED",
            "Model text is not an independent source",
            "Same execution chain is not independent corroboration",
        ],
    }
    assessment.append_activity(
        "corroboration_analyzed",
        summary=f"Independence rows={len(rows)} independent={summary['n_independent']}",
        payload={"n_independent": summary["n_independent"]},
        record_kind="DERIVED_SUMMARY",
    )
    return summary
