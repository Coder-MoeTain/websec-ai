"""Binary detection metrics. Undefined rates stay null."""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import average_precision_score, confusion_matrix, roc_auc_score


def binary_evaluation(y_true: list[int], y_pred: list[int], y_score: list[float] | None = None) -> dict[str, Any]:
    if not y_true or len(y_true) != len(y_pred):
        return {"status": "insufficient_data", "reason": "Labels and predictions do not form a pair."}
    if any(label not in (0, 1) for label in y_true):
        return {"status": "insufficient_data", "reason": "Binary evaluation requires labels 0 and 1."}
    matrix = confusion_matrix(y_true, y_pred, labels=[0, 1])
    true_negative, false_positive, false_negative, true_positive = (int(value) for value in matrix.ravel())
    precision = _ratio(true_positive, true_positive + false_positive)
    recall = _ratio(true_positive, true_positive + false_negative)
    specificity = _ratio(true_negative, true_negative + false_positive)
    negative_precision = _ratio(true_negative, true_negative + false_negative)
    negative_recall = specificity
    return {
        "status": "computed",
        "samples": len(y_true),
        "accuracy": _ratio(true_positive + true_negative, len(y_true)),
        "precision": precision,
        "recall": recall,
        "f1": _f1(precision, recall),
        "macro_f1": _mean([_f1(precision, recall), _f1(negative_precision, negative_recall)]),
        "balanced_accuracy": _mean([recall, specificity]),
        "specificity": specificity,
        "false_positive_rate": _ratio(false_positive, false_positive + true_negative),
        "false_negative_rate": _ratio(false_negative, false_negative + true_positive),
        "pr_auc": _pr_auc(y_true, y_score),
        "roc_auc": _roc_auc(y_true, y_score),
        "confusion_matrix": {"labels": [0, 1], "matrix": matrix.tolist()},
    }


def _ratio(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return numerator / denominator


def _f1(precision: float | None, recall: float | None) -> float | None:
    if precision is None or recall is None:
        return None
    if precision + recall == 0:
        return 0.0
    return 2 * precision * recall / (precision + recall)


def _mean(values: list[float | None]) -> float | None:
    if any(value is None for value in values):
        return None
    return float(sum(values) / len(values))  # type: ignore[arg-type]


def _roc_auc(y_true: list[int], y_score: list[float] | None) -> float | None:
    if y_score is None or len(set(y_true)) < 2:
        return None
    return float(roc_auc_score(y_true, y_score))


def _pr_auc(y_true: list[int], y_score: list[float] | None) -> float | None:
    if y_score is None or len(set(y_true)) < 2 or sum(y_true) == 0:
        return None
    return float(average_precision_score(y_true, y_score))


def majority_prediction(train_labels: list[int], size: int) -> list[int]:
    if not train_labels:
        raise ValueError("The majority baseline needs training labels.")
    counts = np.bincount(np.array(train_labels, dtype=int), minlength=2)
    label = 1 if counts[1] >= counts[0] else 0
    return [int(label)] * size
