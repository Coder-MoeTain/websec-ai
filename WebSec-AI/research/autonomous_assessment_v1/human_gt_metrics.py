"""Phase 8.17 — Human-reviewed lab GT metrics (integrity fix).

- Stable unique finding_id keys (never tool_id alone).
- Pre-review predictions stored separately from human labels.
- P/R/F1 withheld when human labels are insufficient.
- Wilson CI only on real denominators (no max(1, ...) inflation).
Never invents gold. Never writes sealed datasets.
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
from research.autonomous_assessment_v1.eval_harness import (
    MIN_HUMAN_LABELS_FOR_METRICS,
    score_lab_ground_truth,
    stable_finding_key,
)
from research.autonomous_assessment_v1.states import VerificationState
from research.eval.ablation_stats_plan import wilson_interval


def _build_prediction_and_label_rows(
    assessment: AssessmentRecord,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split pre-review predictions from human labels (finding_id keyed)."""
    predictions: list[dict[str, Any]] = []
    human_labels: list[dict[str, Any]] = []
    for f in assessment.findings:
        if f.duplicate_of:
            continue
        key = stable_finding_key(f)
        if not key:
            continue
        predictions.append(
            {
                "finding_key": key,
                "finding_id": key,
                "tool_id": f.tool_id,
                "prediction": str(getattr(f, "system_prediction", None) or "POSITIVE").upper(),
                "source": "system_prediction_pre_review",
            }
        )
        if f.verification_state not in {
            VerificationState.HUMAN_CONFIRMED.value,
            VerificationState.HUMAN_REJECTED.value,
        }:
            continue
        if not f.human_review_id:
            continue
        human_labels.append(
            {
                "finding_key": key,
                "finding_id": key,
                "tool_id": f.tool_id,
                "label": f.verification_state,
                "human_label": f.verification_state,
                "human_review_id": f.human_review_id,
                "source": "human_review_only",
            }
        )
    return predictions, human_labels


def _wilson_for_precision(scored: dict[str, Any]) -> dict[str, Any] | None:
    """Wilson CI on precision only when denominator is real (>0)."""
    if scored.get("withheld"):
        return None
    if not scored.get("precision_meaningful"):
        return None
    den = int(scored.get("precision_denominator") or 0)
    if den <= 0:
        return None
    tp = int(scored.get("tp") or 0)
    return wilson_interval(tp, den)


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

    predictions, human_labels = _build_prediction_and_label_rows(assessment)

    # Persist separately (integrity requirement)
    (out_dir / "PRE_REVIEW_PREDICTIONS.jsonl").write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in predictions),
        encoding="utf-8",
    )
    (out_dir / "HUMAN_LABELS.jsonl").write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in human_labels),
        encoding="utf-8",
    )

    scored = score_lab_ground_truth(
        assessment,
        human_labels,
        predictions=predictions,
    )

    precision_meaningful = bool(scored.get("precision_meaningful")) and not scored.get(
        "withheld"
    )
    wilson = _wilson_for_precision(scored)

    pack = {
        "schema_version": "websec_human_gt_metrics_v1.1.0",
        "assessment_id": assessment.assessment_id,
        "blinded_n_cases": blinded.get("n_cases"),
        "agreement": agreement,
        "gt_export": gt_meta,
        "n_prediction_rows": len(predictions),
        "n_human_gt_rows": len(human_labels),
        "min_human_labels_required": MIN_HUMAN_LABELS_FOR_METRICS,
        "keying": "finding_id",
        "predictions_path": "PRE_REVIEW_PREDICTIONS.jsonl",
        "human_labels_path": "HUMAN_LABELS.jsonl",
        "metrics": scored,
        "precision_meaningful": precision_meaningful,
        "recall_meaningful": bool(scored.get("recall_meaningful")) and not scored.get("withheld"),
        "independent_expert_gt": False,
        "sealed_datasets_modified": False,
        "not_gold_standard": True,
        "note": (
            "P/R/F1 only when ≥2 human labels exist and denominators are real. "
            "Keys are finding_id. Predictions are pre-review; labels are human-only. "
            "Not independent multi-reviewer gold; not sealed GT."
        ),
        "wilson_precision_95": wilson,
    }
    (out_dir / "HUMAN_GT_METRICS.json").write_text(
        json.dumps(pack, indent=2, default=str), encoding="utf-8"
    )
    return pack
