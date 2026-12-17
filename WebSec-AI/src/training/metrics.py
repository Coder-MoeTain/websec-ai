"""Classification metrics. These functions compute numbers from supplied labels."""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)


def binary_metrics(y_true: list[int], y_pred: list[int]) -> dict[str, Any]:
    if not y_true:
        return {"samples": 0}
    labels = [0, 1]
    matrix = confusion_matrix(y_true, y_pred, labels=labels)
    true_negative, false_positive, false_negative, true_positive = (int(value) for value in matrix.ravel())
    negative = true_negative + false_positive
    positive = true_positive + false_negative
    specificity = float(true_negative / negative) if negative else None
    try:
        mcc = float(matthews_corrcoef(y_true, y_pred))
    except ValueError:
        mcc = None
    try:
        balanced = float(balanced_accuracy_score(y_true, y_pred))
    except ValueError:
        balanced = None
    return {
        "samples": len(y_true),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "balanced_accuracy": balanced,
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "specificity": specificity,
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "macro_f1": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(y_true, y_pred, average="weighted", zero_division=0)),
        "mcc": mcc,
        "false_positive_rate": float(false_positive / negative) if negative else None,
        "false_negative_rate": float(false_negative / positive) if positive else None,
        "confusion_matrix": {"labels": labels, "matrix": matrix.tolist()},
        "true_negative": true_negative,
        "false_positive": false_positive,
        "false_negative": false_negative,
        "true_positive": true_positive,
    }


def probability_curves(y_true: list[int], y_score_positive: list[float]) -> dict[str, Any]:
    """ROC and precision-recall from vulnerable-class probabilities."""
    if not y_true or len(y_true) != len(y_score_positive):
        return {
            "roc_auc": None,
            "average_precision": None,
            "roc_curve": None,
            "pr_curve": None,
            "status": "unavailable",
            "reason": "Labels and scores are missing or misaligned.",
        }
    classes = sorted({int(value) for value in y_true})
    if len(classes) < 2:
        return {
            "roc_auc": None,
            "average_precision": None,
            "roc_curve": None,
            "pr_curve": None,
            "status": "unavailable",
            "reason": "Only one class is present, so ROC/PR curves are undefined.",
            "positive_prevalence": float(sum(int(v) == 1 for v in y_true) / len(y_true)),
        }
    fpr, tpr, roc_thresholds = roc_curve(y_true, y_score_positive)
    precision, recall, pr_thresholds = precision_recall_curve(y_true, y_score_positive)
    prevalence = float(sum(int(v) == 1 for v in y_true) / len(y_true))
    return {
        "status": "computed",
        "roc_auc": float(roc_auc_score(y_true, y_score_positive)),
        "average_precision": float(average_precision_score(y_true, y_score_positive)),
        "positive_prevalence": prevalence,
        "roc_curve": {
            "fpr": [float(v) for v in fpr],
            "tpr": [float(v) for v in tpr],
            "thresholds": [float(v) for v in roc_thresholds],
        },
        "pr_curve": {
            "precision": [float(v) for v in precision],
            "recall": [float(v) for v in recall],
            "thresholds": [float(v) for v in pr_thresholds],
        },
    }


def grouped_metrics(records: list[dict], predictions: list[int], field: str, *, min_samples: int = 1) -> dict[str, Any]:
    """Per-group scores. Groups smaller than ``min_samples`` are counted and not scored."""
    grouped: dict[str, list[tuple[int, int]]] = {}
    for record, prediction in zip(records, predictions):
        grouped.setdefault(str(record[field]), []).append((int(record["label"]), int(prediction)))
    reported: dict[str, Any] = {}
    for key, pairs in sorted(grouped.items()):
        if len(pairs) < min_samples:
            reported[key] = {
                "status": "insufficient_sample_count",
                "samples": len(pairs),
                "minimum_samples": min_samples,
                "f1": None,
                "precision": None,
                "recall": None,
            }
            continue
        metrics = binary_metrics([true for true, _pred in pairs], [pred for _true, pred in pairs])
        metrics["status"] = "reported"
        reported[key] = metrics
    return reported


def majority_label(labels: list[int]) -> int:
    if not labels:
        raise ValueError("Cannot compute a majority label from an empty training split.")
    counts = {0: 0, 1: 0}
    for label in labels:
        counts[int(label)] += 1
    if counts[0] == counts[1]:
        return 1
    return 0 if counts[0] > counts[1] else 1


def expected_calibration_error(y_true: list[int], y_pred: list[int], confidences: list[float], n_bins: int = 10) -> dict[str, Any]:
    """Expected calibration error of the predicted-class confidence."""
    if not y_true or len(y_true) != len(confidences):
        return {"samples": 0, "ece": None, "bins": []}
    total = len(y_true)
    bins: list[dict[str, Any]] = []
    ece = 0.0
    for index in range(n_bins):
        lower = index / n_bins
        upper = (index + 1) / n_bins
        chosen = [
            position
            for position, confidence in enumerate(confidences)
            if (confidence >= lower and confidence < upper) or (index == n_bins - 1 and confidence == 1)
        ]
        if not chosen:
            bins.append({"lower": lower, "upper": upper, "samples": 0, "accuracy": None, "confidence": None})
            continue
        accuracy = sum(int(y_true[position] == y_pred[position]) for position in chosen) / len(chosen)
        mean_confidence = sum(confidences[position] for position in chosen) / len(chosen)
        ece += (len(chosen) / total) * abs(accuracy - mean_confidence)
        bins.append(
            {
                "lower": lower,
                "upper": upper,
                "samples": len(chosen),
                "accuracy": accuracy,
                "confidence": mean_confidence,
            }
        )
    return {"samples": total, "bins": n_bins, "ece": ece, "bin_counts": bins}


def bootstrap_confidence_interval(
    y_true: list[int],
    y_pred: list[int],
    *,
    metric: str = "macro_f1",
    n_resamples: int = 1000,
    seed: int = 42,
    alpha: float = 0.05,
) -> dict[str, Any]:
    """Percentile bootstrap interval. An empty slice returns no interval."""
    if not y_true or len(y_true) != len(y_pred):
        return {"metric": metric, "samples": 0, "low": None, "high": None}
    point = binary_metrics(y_true, y_pred).get(metric)
    generator = np.random.default_rng(seed)
    scores: list[float] = []
    size = len(y_true)
    true_array = np.array(y_true)
    pred_array = np.array(y_pred)
    for _ in range(n_resamples):
        indexes = generator.integers(0, size, size)
        value = binary_metrics(true_array[indexes].tolist(), pred_array[indexes].tolist()).get(metric)
        if value is not None:
            scores.append(float(value))
    if not scores or point is None:
        return {"metric": metric, "samples": size, "point": point, "low": None, "high": None, "resamples": 0}
    low = float(np.quantile(scores, alpha / 2))
    high = float(np.quantile(scores, 1 - alpha / 2))
    return {
        "metric": metric,
        "samples": size,
        "point": float(point),
        "low": low,
        "high": high,
        "alpha": alpha,
        "resamples": len(scores),
        "seed": seed,
    }


def mcnemar_test(y_true: list[int], first: list[int], second: list[int]) -> dict[str, Any]:
    """Paired comparison of two predictors on the same records.

    The p-value is the chi-square survival function with one degree of freedom
    and a continuity correction. It is not computed when the two predictors
    never disagree.
    """
    import math

    if not y_true or not (len(y_true) == len(first) == len(second)):
        return {"status": "not_run", "reason": "The two prediction lists do not match the labels."}
    first_only = 0
    second_only = 0
    for truth, left, right in zip(y_true, first, second):
        left_ok = int(left) == int(truth)
        right_ok = int(right) == int(truth)
        if left_ok and not right_ok:
            first_only += 1
        elif right_ok and not left_ok:
            second_only += 1
    disagreements = first_only + second_only
    if disagreements == 0:
        return {
            "status": "not_run",
            "reason": "The predictors never disagree, so McNemar's test has no table to compare.",
            "first_correct_second_wrong": first_only,
            "second_correct_first_wrong": second_only,
        }
    statistic = (abs(first_only - second_only) - 1) ** 2 / disagreements
    p_value = math.erfc(math.sqrt(statistic / 2))
    return {
        "status": "computed",
        "test": "mcnemar_continuity_correction",
        "first_correct_second_wrong": first_only,
        "second_correct_first_wrong": second_only,
        "statistic": statistic,
        "p_value": p_value,
    }


def class_weights(labels: list[int]) -> Any:
    import torch

    counts = np.bincount(np.array(labels, dtype=int), minlength=2).astype(float)
    counts[counts == 0] = 1.0
    weights = counts.sum() / (2.0 * counts)
    return torch.tensor(weights, dtype=torch.float)
