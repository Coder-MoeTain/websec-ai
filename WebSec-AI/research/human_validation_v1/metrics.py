"""Inter-rater metrics with explicit edge-case statuses."""

from __future__ import annotations

from collections import Counter
from typing import Any

from research.human_validation_v1 import DECISIONS


def cohen_kappa(left: list[str], right: list[str]) -> dict[str, Any]:
    if len(left) != len(right):
        return {
            "status": "missing_reviews",
            "value": None,
            "explanation": "Paired labels are incomplete; Cohen's Kappa was not calculated.",
        }
    n = len(left)
    if n < 2:
        return {
            "status": "insufficient_samples",
            "value": None,
            "explanation": "Cohen's Kappa needs at least two paired reviews.",
        }
    labels = set(left) | set(right)
    if len(labels) < 2:
        return {
            "status": "single_class",
            "value": None,
            "explanation": "All paired labels fall in one class; Kappa is undefined.",
        }
    observed = sum(a == b for a, b in zip(left, right)) / n
    expected = sum((left.count(v) / n) * (right.count(v) / n) for v in labels)
    denom = 1.0 - expected
    if denom == 0:
        return {
            "status": "zero_expected_agreement_denominator",
            "value": None,
            "explanation": "Expected agreement is 1; the Kappa denominator is zero.",
        }
    return {
        "status": "ok",
        "value": round((observed - expected) / denom, 4),
        "observed_agreement": round(observed, 4),
        "expected_agreement": round(expected, 4),
        "n": n,
        "explanation": "Cohen's Kappa on locked independent decisions.",
    }


def confusion_matrix(left: list[str], right: list[str]) -> dict[str, dict[str, int]]:
    matrix = {row: {col: 0 for col in DECISIONS} for row in DECISIONS}
    for a, b in zip(left, right):
        if a in matrix and b in matrix[a]:
            matrix[a][b] += 1
    return matrix


def per_class_agreement(left: list[str], right: list[str]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for label in DECISIONS:
        idx = [i for i, (a, b) in enumerate(zip(left, right)) if a == label or b == label]
        if not idx:
            out[label] = {"n": 0, "agreements": 0, "rate": None}
            continue
        agreements = sum(left[i] == right[i] == label or (left[i] == right[i]) for i in idx)
        # Count pairs where both reviewers used this label, over pairs where either used it.
        both = sum(left[i] == label and right[i] == label for i in idx)
        either = len(idx)
        out[label] = {
            "n_either": either,
            "n_both": both,
            "rate": round(both / either, 4) if either else None,
        }
        _ = agreements
    return out


def agreement_report(
    pairs: list[tuple[str, str]],
    *,
    required_pairs: int,
    reviewer_a_complete: int,
    reviewer_b_complete: int,
    total_cases: int,
) -> dict[str, Any]:
    complete = len(pairs) == required_pairs and required_pairs > 0
    if not complete:
        return {
            "status": "incomplete",
            "explanation": "Final inter-rater metrics are withheld until every required pair is locked.",
            "paired_locked": len(pairs),
            "required_pairs": required_pairs,
            "exact_agreement": None,
            "disagreement_count": None,
            "agreement_percentage": None,
            "cohen_kappa": {
                "status": "missing_reviews",
                "value": None,
                "explanation": "Required paired reviews are incomplete.",
            },
            "confusion_matrix": None,
            "per_class_agreement": None,
            "reviewer_completion": {
                "reviewer_a": reviewer_a_complete,
                "reviewer_b": reviewer_b_complete,
                "total_cases": total_cases,
                "reviewer_a_rate": round(reviewer_a_complete / total_cases, 4) if total_cases else None,
                "reviewer_b_rate": round(reviewer_b_complete / total_cases, 4) if total_cases else None,
            },
        }
    left = [a for a, _ in pairs]
    right = [b for _, b in pairs]
    exact = sum(a == b for a, b in pairs)
    disagreements = len(pairs) - exact
    return {
        "status": "complete",
        "explanation": "All required independent reviews are locked.",
        "paired_locked": len(pairs),
        "required_pairs": required_pairs,
        "exact_agreement": exact,
        "disagreement_count": disagreements,
        "agreement_percentage": round(100.0 * exact / len(pairs), 2),
        "cohen_kappa": cohen_kappa(left, right),
        "confusion_matrix": confusion_matrix(left, right),
        "per_class_agreement": per_class_agreement(left, right),
        "label_counts": {"reviewer_a": dict(Counter(left)), "reviewer_b": dict(Counter(right))},
        "reviewer_completion": {
            "reviewer_a": reviewer_a_complete,
            "reviewer_b": reviewer_b_complete,
            "total_cases": total_cases,
            "reviewer_a_rate": round(reviewer_a_complete / total_cases, 4) if total_cases else None,
            "reviewer_b_rate": round(reviewer_b_complete / total_cases, 4) if total_cases else None,
        },
    }
