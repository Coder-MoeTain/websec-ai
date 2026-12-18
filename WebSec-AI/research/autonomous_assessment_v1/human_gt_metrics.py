"""Phase 8.16-4 — Human-reviewed lab GT metrics scaffolding.

Computes P/R/F1 only when human labels exist. Never invents gold.
Never writes sealed datasets.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from research.autonomous_assessment_v1.assessment import AssessmentRecord
from research.autonomous_assessment_v1.blinded_gt import (
    build_blinded_review_package,
    build_ground_truth_dataset,
    compute_reviewer_agreement,
)
from research.autonomous_assessment_v1.eval_harness import score_lab_ground_truth
from research.autonomous_assessment_v1.states import VerificationState
from research.eval.ablation_stats_plan import wilson_interval


def build_human_gt_metrics_pack(
    assessment: AssessmentRecord,
    *,
    out_dir: Path,
) -> dict[str, Any]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if "sealed" in out_dir.parts and "websec_independent_v1" in out_dir.parts:
        raise ValueError("refuses_sealed_evaluation_path")

    blinded = build_blinded_review_package(assessment)
    agreement = compute_reviewer_agreement(assessment)
    gt_meta = build_ground_truth_dataset(assessment, out_dir=out_dir / "lab_gt", package=blinded)

    # Build GT rows from human-finalized findings only
    gt_rows = []
    for f in assessment.findings:
        if f.duplicate_of:
            continue
        if f.verification_state not in {
            VerificationState.HUMAN_CONFIRMED.value,
            VerificationState.HUMAN_REJECTED.value,
        }:
            continue
        if not f.human_review_id:
            continue
        gt_rows.append(
            {
                "finding_key": f.tool_id,
                "label": f.verification_state,
            }
        )

    scored = score_lab_ground_truth(assessment, gt_rows)
    pack = {
        "schema_version": "websec_human_gt_metrics_v1.0.0",
        "assessment_id": assessment.assessment_id,
        "blinded_n_cases": blinded.get("n_cases"),
        "agreement": agreement,
        "gt_export": gt_meta,
        "n_human_gt_rows": len(gt_rows),
        "metrics": scored,
        "precision_meaningful": bool(gt_rows) and not scored.get("withheld"),
        "independent_expert_gt": False,
        "sealed_datasets_modified": False,
        "not_gold_standard": True,
        "note": (
            "P/R/F1 only when human labels exist on this lab assessment. "
            "Not independent multi-reviewer gold; not sealed GT."
        ),
        "wilson_example_if_scores": (
            wilson_interval(
                int(scored.get("tp") or 0),
                max(1, int((scored.get("tp") or 0) + (scored.get("fp") or 0))),
            )
            if not scored.get("withheld")
            else None
        ),
    }
    (out_dir / "HUMAN_GT_METRICS.json").write_text(
        json.dumps(pack, indent=2, default=str), encoding="utf-8"
    )
    return pack
