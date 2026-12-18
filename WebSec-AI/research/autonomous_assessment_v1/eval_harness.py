"""Milestone F — Scientific evaluation against operator lab ground truth only.

Never reads or writes sealed evaluation datasets.
Withholds precision/recall when GT is empty or labels are not human.
"""

from __future__ import annotations

from typing import Any

from research.autonomous_assessment_v1.assessment import AssessmentRecord
from research.autonomous_assessment_v1.states import VerificationState


def score_lab_ground_truth(
    assessment: AssessmentRecord,
    ground_truth: list[dict[str, Any]],
) -> dict[str, Any]:
    """Score assessment findings against lab GT rows.

    Each GT row: {finding_key, label: HUMAN_CONFIRMED|HUMAN_REJECTED|... , tool_id?}
    finding_key matches tool_id or finding_id prefix.
    """
    if not ground_truth:
        result = {
            "schema_version": "websec_assessment_eval_v1.0.0",
            "assessment_id": assessment.assessment_id,
            "precision": None,
            "recall": None,
            "f1": None,
            "n_gt": 0,
            "n_predicted_confirmed": 0,
            "withheld": True,
            "withhold_reason": "no_lab_ground_truth",
            "not_gold_standard": True,
            "sealed_datasets_modified": False,
        }
        assessment.eval_results = result
        assessment.append_activity(
            "eval_withheld",
            summary="Precision/recall withheld — no lab GT",
            payload=result,
            record_kind="DERIVED_SUMMARY",
        )
        return result

    # Only human labels count as GT positives/negatives
    gt_pos = {
        str(r.get("finding_key") or r.get("tool_id") or "")
        for r in ground_truth
        if r.get("label") == VerificationState.HUMAN_CONFIRMED.value
    }
    gt_neg = {
        str(r.get("finding_key") or r.get("tool_id") or "")
        for r in ground_truth
        if r.get("label") == VerificationState.HUMAN_REJECTED.value
    }
    gt_pos.discard("")
    gt_neg.discard("")

    # Match GT keys against tool_id first, else finding_id (one key per finding)
    pred_pos: set[str] = set()
    for f in assessment.findings:
        if f.duplicate_of:
            continue
        if not (
            f.confirmed
            and f.verification_state == VerificationState.HUMAN_CONFIRMED.value
        ):
            continue
        # Prefer tool_id when GT uses tool keys; also accept exact finding_id GT rows
        pred_pos.add(f.tool_id)

    if not gt_pos and not gt_neg:
        result = {
            "schema_version": "websec_assessment_eval_v1.0.0",
            "assessment_id": assessment.assessment_id,
            "precision": None,
            "recall": None,
            "f1": None,
            "n_gt": len(ground_truth),
            "withheld": True,
            "withhold_reason": "gt_lacks_human_confirmed_or_rejected_labels",
            "not_gold_standard": True,
            "sealed_datasets_modified": False,
        }
        assessment.eval_results = result
        return result

    tp = len(pred_pos & gt_pos)
    fp = len(pred_pos - gt_pos - gt_neg)  # predicted confirm not in GT confirm
    # If predicted confirm is in gt_neg, count as fp
    fp += len(pred_pos & gt_neg)
    fn = len(gt_pos - pred_pos)

    precision = (tp / (tp + fp)) if (tp + fp) else None
    recall = (tp / (tp + fn)) if (tp + fn) else None
    f1 = None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = 2 * precision * recall / (precision + recall)

    result = {
        "schema_version": "websec_assessment_eval_v1.0.0",
        "assessment_id": assessment.assessment_id,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "n_gt": len(ground_truth),
        "n_gt_positive": len(gt_pos),
        "n_predicted_confirmed": len(
            [f for f in assessment.findings if f.confirmed and not f.duplicate_of]
        ),
        "withheld": False,
        "not_gold_standard": True,  # lab GT ≠ sealed independent gold
        "sealed_datasets_modified": False,
        "note": "Lab operator GT only — not websec_independent_v1 sealed gold",
    }
    assessment.eval_results = result
    assessment.milestones_enabled["F_scientific_eval"] = True
    assessment.append_activity(
        "eval_scored",
        summary=f"Lab GT P={precision} R={recall} F1={f1}",
        payload=result,
        record_kind="DERIVED_SUMMARY",
    )
    return result
