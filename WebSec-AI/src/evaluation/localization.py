"""Line-level localization metrics."""

from __future__ import annotations

from typing import Any

from src.analysis.localization.lines import line_iou


def localization_evaluation(
    predicted: list[dict[str, int] | None],
    gold: list[dict[str, int] | None],
) -> dict[str, Any]:
    if not gold or len(gold) != len(predicted):
        return {"status": "insufficient_data", "reason": "Localization rows are missing or misaligned."}
    pairs = [(pred, truth) for pred, truth in zip(predicted, gold) if truth]
    if not pairs:
        return {"status": "insufficient_data", "reason": "No gold line spans were available."}
    ious = [line_iou(pred, truth) for pred, truth in pairs]
    defined = [value for value in ious if value is not None]
    true_positive = sum(1 for value in defined if value > 0)
    false_negative = sum(1 for pred, _truth in pairs if not pred)
    false_positive = sum(1 for pred, _truth in pairs if pred and line_iou(pred, _truth) == 0)
    precision = true_positive / (true_positive + false_positive) if (true_positive + false_positive) else None
    recall = true_positive / (true_positive + false_negative) if (true_positive + false_negative) else None
    f1 = None
    if precision is not None and recall is not None:
        f1 = 0.0 if precision + recall == 0 else 2 * precision * recall / (precision + recall)
    return {
        "status": "computed",
        "samples_with_gold": len(pairs),
        "line_precision": precision,
        "line_recall": recall,
        "line_f1": f1,
        "mean_iou": (sum(defined) / len(defined)) if defined else None,
        "localization_accuracy": (sum(1 for value in defined if value >= 0.5) / len(defined)) if defined else None,
    }
