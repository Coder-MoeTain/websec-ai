"""Milestone F / Phase 8.17 — Scientific evaluation against operator lab ground truth.

Never reads or writes sealed evaluation datasets.
Uses stable finding_id keys. Separates system predictions from human labels.
Withholds precision/recall/F1 when human labels are insufficient.
"""

from __future__ import annotations

from typing import Any

from research.autonomous_assessment_v1.assessment import AssessmentFinding, AssessmentRecord
from research.autonomous_assessment_v1.states import VerificationState

# Minimum distinct human-labeled findings required to publish P/R/F1
MIN_HUMAN_LABELS_FOR_METRICS = 2


def stable_finding_key(finding: AssessmentFinding | dict[str, Any]) -> str:
    """Stable unique key per finding — never tool_id alone (same-tool collisions)."""
    if isinstance(finding, dict):
        key = str(finding.get("finding_id") or finding.get("finding_key") or "").strip()
    else:
        key = str(finding.finding_id or "").strip()
    return key


def score_lab_ground_truth(
    assessment: AssessmentRecord,
    ground_truth: list[dict[str, Any]],
    *,
    predictions: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Score system predictions against human GT rows.

    GT row: {finding_key|finding_id, label: HUMAN_CONFIRMED|HUMAN_REJECTED, ...}
    Prediction row (optional): {finding_key|finding_id, prediction: POSITIVE|NEGATIVE}
    If predictions omitted, use assessment.findings[].system_prediction keyed by finding_id.
    """
    base = {
        "schema_version": "websec_assessment_eval_v1.1.0",
        "assessment_id": assessment.assessment_id,
        "precision": None,
        "recall": None,
        "f1": None,
        "tp": 0,
        "fp": 0,
        "fn": 0,
        "tn": 0,
        "n_gt": len(ground_truth or []),
        "n_gt_positive": 0,
        "n_gt_negative": 0,
        "n_predicted_positive": 0,
        "precision_meaningful": False,
        "recall_meaningful": False,
        "f1_meaningful": False,
        "withheld": True,
        "not_gold_standard": True,
        "sealed_datasets_modified": False,
        "keying": "finding_id",
    }

    if not ground_truth:
        result = {
            **base,
            "withhold_reason": "no_lab_ground_truth",
            "n_gt": 0,
        }
        assessment.eval_results = result
        assessment.append_activity(
            "eval_withheld",
            summary="Precision/recall withheld — no lab GT",
            payload=result,
            record_kind="DERIVED_SUMMARY",
        )
        return result

    # Human labels keyed by stable finding_id
    gt_pos: set[str] = set()
    gt_neg: set[str] = set()
    for r in ground_truth:
        key = str(r.get("finding_id") or r.get("finding_key") or "").strip()
        if not key:
            continue
        label = r.get("label") or r.get("human_label")
        if label == VerificationState.HUMAN_CONFIRMED.value:
            gt_pos.add(key)
        elif label == VerificationState.HUMAN_REJECTED.value:
            gt_neg.add(key)

    n_human = len(gt_pos | gt_neg)
    base["n_gt_positive"] = len(gt_pos)
    base["n_gt_negative"] = len(gt_neg)

    if n_human == 0:
        result = {
            **base,
            "withhold_reason": "gt_lacks_human_confirmed_or_rejected_labels",
        }
        assessment.eval_results = result
        return result

    if n_human < MIN_HUMAN_LABELS_FOR_METRICS:
        result = {
            **base,
            "withhold_reason": "insufficient_human_labels",
            "min_human_labels_required": MIN_HUMAN_LABELS_FOR_METRICS,
            "n_human_labeled": n_human,
        }
        assessment.eval_results = result
        assessment.append_activity(
            "eval_withheld",
            summary=f"P/R/F1 withheld — only {n_human} human label(s)",
            payload=result,
            record_kind="DERIVED_SUMMARY",
        )
        return result

    # System predictions (pre-review), never post-review confirmed flags
    pred_pos: set[str] = set()
    if predictions is not None:
        for r in predictions:
            key = str(r.get("finding_id") or r.get("finding_key") or "").strip()
            if not key:
                continue
            pred = str(r.get("prediction") or r.get("system_prediction") or "").upper()
            if pred == "POSITIVE":
                pred_pos.add(key)
    else:
        for f in assessment.findings:
            if f.duplicate_of:
                continue
            key = stable_finding_key(f)
            if not key:
                continue
            if key not in gt_pos and key not in gt_neg:
                continue
            pred = str(getattr(f, "system_prediction", None) or "POSITIVE").upper()
            if pred != "NEGATIVE":
                pred_pos.add(key)

    labeled = gt_pos | gt_neg
    pred_pos &= labeled

    tp = len(pred_pos & gt_pos)
    fp = len(pred_pos & gt_neg)
    fn = len(gt_pos - pred_pos)  # human confirmed, system not positive
    tn = len(gt_neg - pred_pos)  # human rejected, system not positive

    precision_den = tp + fp
    recall_den = tp + fn
    precision = (tp / precision_den) if precision_den > 0 else None
    recall = (tp / recall_den) if recall_den > 0 else None
    f1 = None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = 2 * precision * recall / (precision + recall)

    precision_meaningful = precision_den > 0 and precision is not None
    recall_meaningful = recall_den > 0 and recall is not None
    f1_meaningful = bool(precision_meaningful and recall_meaningful and f1 is not None)

    # Withhold published headline metrics if neither precision nor recall is meaningful
    withhold = not (precision_meaningful or recall_meaningful)
    withhold_reason = None
    if withhold:
        withhold_reason = "no_scorable_prediction_label_pairs"
    # Rejected-only: precision meaningful (all FP), recall not (no gt positives)
    # Confirmed-only: both meaningful if predictions align

    result = {
        **base,
        "precision": precision if precision_meaningful else None,
        "recall": recall if recall_meaningful else None,
        "f1": f1 if f1_meaningful else None,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "n_predicted_positive": len(pred_pos),
        "n_predicted_confirmed": len(
            [f for f in assessment.findings if f.confirmed and not f.duplicate_of]
        ),
        "precision_meaningful": precision_meaningful,
        "recall_meaningful": recall_meaningful,
        "f1_meaningful": f1_meaningful,
        "precision_denominator": precision_den,
        "recall_denominator": recall_den,
        "withheld": withhold,
        "withhold_reason": withhold_reason,
        "n_human_labeled": n_human,
        "note": (
            "Lab operator GT only — predictions are pre-review system_prediction; "
            "human labels are HUMAN_CONFIRMED/HUMAN_REJECTED. Not sealed gold."
        ),
    }
    assessment.eval_results = result
    if not withhold:
        assessment.milestones_enabled["F_scientific_eval"] = True
        assessment.append_activity(
            "eval_scored",
            summary=f"Lab GT P={precision} R={recall} F1={f1}",
            payload=result,
            record_kind="DERIVED_SUMMARY",
        )
    else:
        assessment.append_activity(
            "eval_withheld",
            summary="P/R/F1 withheld — no scorable pairs",
            payload=result,
            record_kind="DERIVED_SUMMARY",
        )
    return result
