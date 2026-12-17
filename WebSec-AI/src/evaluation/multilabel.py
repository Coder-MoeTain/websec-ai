"""Ten-CWE multi-label metrics.

A CWE with no positive test label does not receive a zero F1. The entry is
``insufficient_data``.
"""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import average_precision_score, hamming_loss


def multilabel_evaluation(
    y_true: list[list[int]],
    y_pred: list[list[int]],
    label_names: list[str],
    y_score: list[list[float]] | None = None,
) -> dict[str, Any]:
    if not y_true or len(y_true) != len(y_pred):
        return {"status": "insufficient_data", "reason": "Multi-label rows are missing or misaligned."}
    truth = np.array(y_true, dtype=int)
    pred = np.array(y_pred, dtype=int)
    if truth.shape != pred.shape or truth.shape[1] != len(label_names):
        return {"status": "insufficient_data", "reason": "Label width does not match the ten CWE names."}
    per_label = {}
    f1_values = []
    for index, name in enumerate(label_names):
        metrics = _one_label(truth[:, index], pred[:, index], None if y_score is None else [row[index] for row in y_score])
        per_label[name] = metrics
        if metrics["f1"] is not None:
            f1_values.append(metrics["f1"])
    exact = float(np.all(truth == pred, axis=1).mean())
    support = truth.sum(axis=0)
    weighted = None
    if f1_values and int(support.sum()) > 0:
        weights = []
        scores = []
        for index, name in enumerate(label_names):
            if per_label[name]["f1"] is None:
                continue
            weights.append(float(support[index]))
            scores.append(per_label[name]["f1"])
        if sum(weights) > 0:
            weighted = float(sum(weight * score for weight, score in zip(weights, scores)) / sum(weights))
    return {
        "status": "computed",
        "samples": len(y_true),
        "per_cwe": per_label,
        "macro_f1": (sum(f1_values) / len(f1_values)) if f1_values else None,
        "micro_f1": _micro(truth, pred),
        "weighted_f1": weighted,
        "hamming_loss": float(hamming_loss(truth, pred)),
        "exact_match_accuracy": exact,
        "labels_with_support": int(sum(value > 0 for value in support)),
    }


def _one_label(truth: Any, pred: Any, scores: list[float] | None) -> dict[str, Any]:
    true_positive = int(np.sum((truth == 1) & (pred == 1)))
    false_positive = int(np.sum((truth == 0) & (pred == 1)))
    false_negative = int(np.sum((truth == 1) & (pred == 0)))
    support = int(np.sum(truth == 1))
    if support == 0:
        return {"status": "insufficient_data", "support": 0, "precision": None, "recall": None, "f1": None, "pr_auc": None}
    precision = true_positive / (true_positive + false_positive) if (true_positive + false_positive) else None
    recall = true_positive / support
    f1 = None if precision is None else (0.0 if precision + recall == 0 else 2 * precision * recall / (precision + recall))
    pr_auc = None
    if scores is not None and len(set(truth.tolist())) > 1:
        pr_auc = float(average_precision_score(truth, scores))
    return {"status": "computed", "support": support, "precision": precision, "recall": recall, "f1": f1, "pr_auc": pr_auc}


def _micro(truth: Any, pred: Any) -> float | None:
    true_positive = int(np.sum((truth == 1) & (pred == 1)))
    false_positive = int(np.sum((truth == 0) & (pred == 1)))
    false_negative = int(np.sum((truth == 1) & (pred == 0)))
    if true_positive + false_positive == 0 or true_positive + false_negative == 0:
        return None
    precision = true_positive / (true_positive + false_positive)
    recall = true_positive / (true_positive + false_negative)
    if precision + recall == 0:
        return 0.0
    return 2 * precision * recall / (precision + recall)
