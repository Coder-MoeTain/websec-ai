"""Milestone D — Blinded human review packages + ground-truth dataset builder.

Never includes gold labels in blinded packages.
Never writes sealed evaluation trees.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from uuid import uuid4

from research.autonomous_assessment_v1.assessment import AssessmentRecord
from research.autonomous_assessment_v1.states import VerificationState
from research.autonomous_execution_v1.events import utc_now
from research.eval.ablation_stats_plan import wilson_interval


FORBIDDEN_BLIND_FIELDS = frozenset(
    {
        "confirmed",
        "human_review_id",
        "expected_label",
        "gold_label",
        "author_label",
        "verification_state",  # strip final human state from blind pack
        "evidence_notes",  # may leak human decisions
        "system_prediction",  # Phase 8.19: hide AI prediction from reviewers
        "prediction",
        "eval_results",
        "n_predicted_confirmed",
    }
)


def _cohen_kappa(labels_a: list[str], labels_b: list[str]) -> float | None:
    if not labels_a or len(labels_a) != len(labels_b):
        return None
    n = len(labels_a)
    from collections import Counter

    po = sum(1 for a, b in zip(labels_a, labels_b) if a == b) / n
    ca, cb = Counter(labels_a), Counter(labels_b)
    cats = set(ca) | set(cb)
    pe = sum((ca[c] / n) * (cb[c] / n) for c in cats)
    if abs(1.0 - pe) < 1e-12:
        return 1.0 if po == 1.0 else 0.0
    return round((po - pe) / (1.0 - pe), 4)


def build_blinded_review_package(assessment: AssessmentRecord) -> dict[str, Any]:
    """Create blinded cases from candidate findings (no gold / no CONFIRMED)."""
    cases: list[dict[str, Any]] = []
    for f in assessment.findings:
        if f.duplicate_of:
            continue
        case_id = f"case_{uuid4().hex[:10]}"
        cases.append(
            {
                "schema_version": "websec_assessment_blinded_case_v1.0.0",
                "case_id": case_id,
                "assessment_id": assessment.assessment_id,
                "finding_id": f.finding_id,
                "title": f.title,
                "tool_id": f.tool_id,
                "observation_ids": list(f.observation_ids),
                "artifact_sha256s": list(f.artifact_sha256s),
                "is_simulation": f.is_simulation,
                "independent_sources": f.independent_sources,
                "reviewer_prompt": (
                    "Review this scanner-reported candidate. "
                    "Label HUMAN_CONFIRMED only with sufficient independent evidence; "
                    "otherwise HUMAN_REJECTED or leave as needing more evidence. "
                    "Do not treat model text as evidence."
                ),
                # Explicitly absent gold:
                "gold_label": None,
                "blinded": True,
            }
        )
    package = {
        "schema_version": "websec_assessment_blinded_package_v1.0.0",
        "assessment_id": assessment.assessment_id,
        "created_at": utc_now(),
        "n_cases": len(cases),
        "cases": cases,
        "forbidden_fields": sorted(FORBIDDEN_BLIND_FIELDS),
        "note": "Blinded — no gold labels; CONFIRMED remains human-only after unblinding",
    }
    assessment.append_activity(
        "blinded_package_built",
        summary=f"Blinded review package with {len(cases)} cases",
        payload={"n_cases": len(cases)},
    )
    assessment.milestones_enabled["D_human_validation"] = True
    return package


def record_blinded_response(
    assessment: AssessmentRecord,
    *,
    case_id: str,
    finding_id: str,
    reviewer_slot: str,
    label: str,
    rationale: str,
    confidence: str = "medium",
) -> dict[str, Any]:
    if label not in {
        VerificationState.HUMAN_CONFIRMED.value,
        VerificationState.HUMAN_REJECTED.value,
        "NEEDS_MORE_EVIDENCE",
    }:
        return {"ok": False, "error": "invalid_label"}
    row = {
        "case_id": case_id,
        "finding_id": finding_id,
        "reviewer_slot": reviewer_slot,
        "label": label,
        "rationale": rationale,
        "confidence": confidence,
        "completed_at": utc_now(),
        "completed": True,
    }
    assessment.dual_reviews.append(
        {
            "kind": "blinded_response",
            **row,
        }
    )
    assessment.append_activity(
        "blinded_response_recorded",
        summary=f"{reviewer_slot} labeled {finding_id} as {label}",
        payload=row,
    )
    return {"ok": True, "response": row}


def compute_reviewer_agreement(assessment: AssessmentRecord) -> dict[str, Any]:
    """Pairwise agreement over blinded responses with same finding_id."""
    by_finding: dict[str, list[dict[str, Any]]] = {}
    for row in assessment.dual_reviews:
        if row.get("kind") != "blinded_response":
            continue
        by_finding.setdefault(row["finding_id"], []).append(row)

    paired_a: list[str] = []
    paired_b: list[str] = []
    n_agree = 0
    n_paired = 0
    for fid, rows in by_finding.items():
        if len(rows) < 2:
            continue
        a, b = rows[0]["label"], rows[1]["label"]
        paired_a.append(a)
        paired_b.append(b)
        n_paired += 1
        if a == b:
            n_agree += 1

    kappa = _cohen_kappa(paired_a, paired_b)
    agree_rate = (n_agree / n_paired) if n_paired else None
    return {
        "schema_version": "websec_assessment_reviewer_agreement_v1.0.0",
        "assessment_id": assessment.assessment_id,
        "n_paired": n_paired,
        "n_agree": n_agree,
        "agreement_rate": agree_rate,
        "cohen_kappa": kappa,
        "agreement_rate_wilson_95": (
            wilson_interval(n_agree, n_paired) if n_paired else None
        ),
        "note": "Agreement only over completed blinded responses; empty slots not fabricated",
    }


def build_ground_truth_dataset(
    assessment: AssessmentRecord,
    *,
    out_dir: Path,
    package: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Export unsealed lab GT from human labels only (post-review)."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    # Refuse sealed paths
    sealed_marker = "websec_independent_v1" + str(Path("sealed"))
    if "sealed" in out_dir.parts and "websec_independent_v1" in out_dir.parts:
        raise ValueError("refuses_sealed_evaluation_path")

    rows: list[dict[str, Any]] = []
    for f in assessment.findings:
        if f.duplicate_of:
            continue
        if f.verification_state not in {
            VerificationState.HUMAN_CONFIRMED.value,
            VerificationState.HUMAN_REJECTED.value,
        }:
            continue
        rows.append(
            {
                "finding_id": f.finding_id,
                # Phase 8.17: stable unique key is finding_id (tool_id collides)
                "finding_key": f.finding_id,
                "tool_id": f.tool_id,
                "label": f.verification_state,
                "confirmed": f.confirmed,
                "human_review_id": f.human_review_id,
                "system_prediction": getattr(f, "system_prediction", "POSITIVE"),
                "observation_ids": list(f.observation_ids),
                "artifact_sha256s": list(f.artifact_sha256s),
                "assessment_id": assessment.assessment_id,
                "is_simulation": f.is_simulation,
                "source": "human_review_only",
            }
        )

    blind = package or build_blinded_review_package(assessment)
    agreement = compute_reviewer_agreement(assessment)

    gt_path = out_dir / "ground_truth.jsonl"
    with gt_path.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")

    (out_dir / "blinded_package.json").write_text(
        json.dumps(blind, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (out_dir / "reviewer_agreement.json").write_text(
        json.dumps(agreement, indent=2), encoding="utf-8"
    )
    meta = {
        "schema_version": "websec_assessment_lab_gt_v1.0.0",
        "assessment_id": assessment.assessment_id,
        "n_gt_rows": len(rows),
        "gt_path": str(gt_path).replace("\\", "/"),
        "blinded_package_path": str(out_dir / "blinded_package.json").replace("\\", "/"),
        "agreement": agreement,
        "sealed_datasets_modified": False,
        "not_gold_standard": True,
        "created_at": utc_now(),
    }
    (out_dir / "manifest.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    assessment.append_activity(
        "ground_truth_exported",
        summary=f"Exported {len(rows)} human GT rows",
        payload=meta,
    )
    return meta
