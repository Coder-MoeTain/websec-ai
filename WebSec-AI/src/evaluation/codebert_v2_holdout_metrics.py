"""Metrics for a custody-verified CodeBERT evaluation, with no dataset access."""

from collections import defaultdict
from math import isfinite

import numpy as np
from sklearn.metrics import auc

from src.training.metrics import binary_metrics, probability_curves


def _counts_metrics(y, p, threshold):
    pred = [int(score >= threshold) for score in p]
    metrics = binary_metrics(y, pred)
    curves = probability_curves(y, p)
    pr = curves["pr_curve"]
    return metrics | {"roc_auc": curves["roc_auc"], "average_precision": curves["average_precision"],
                      "pr_auc_trapezoidal": float(auc(pr["recall"], pr["precision"])) if pr else None}


def _bootstrap(y, pred, families, *, draws, seed):
    counts = defaultdict(lambda: np.zeros(4, dtype=np.int64))
    for label, decision, family in zip(y, pred, families, strict=True):
        counts[family][2 * label + decision] += 1
    cells = np.stack([counts[family] for family in sorted(counts)])
    rng = np.random.default_rng(seed)
    # Work in batches so memory does not grow with draws times corpus size.
    tallies = []
    for start in range(0, draws, 128):
        replicate = rng.integers(len(cells), size=(min(128, draws-start), len(cells)))
        tallies.append(cells[replicate].sum(axis=1))
    tn, fp, fn, tp = np.concatenate(tallies).astype(float).T

    def divide(a, b):
        return np.divide(a, b, where=b != 0, out=np.full_like(b, np.nan))

    intervals = {
        "precision": divide(tp, tp+fp), "recall": divide(tp, tp+fn),
        "specificity": divide(tn, tn+fp), "accuracy": divide(tn+tp, tn+tp+fp+fn),
        "macro_f1": (divide(2*tp, 2*tp+fp+fn) + divide(2*tn, 2*tn+fp+fn)) / 2,
        "mcc": divide(tp*tn-fp*fn, np.sqrt((tp+fp)*(tp+fn)*(tn+fp)*(tn+fn))),
    }

    def summarize(values):
        valid = values[np.isfinite(values)]
        return {"valid_draws": int(valid.size),
                "interval_95": np.quantile(valid, [.025, .975]).tolist() if valid.size else None}

    return {"draws": draws, "seed": seed, "project_families": len(cells),
            "intervals": {name: summarize(values) for name, values in intervals.items()}}


def evaluate_released(
    labels, probabilities, project_families, languages, verified_positive_cwes, *,
    threshold, min_language_per_class, min_cwe_positives, min_project_families, draws=2000, seed=42,
):
    """Consume already joined and custody-verified gold, not a local split path.

    The caller must preregister the support rules, verify custody/eligibility and
    ensure scores were sealed before release. This function does not do those
    checks and never grants deployment approval.
    """
    rows = list(zip(labels, probabilities, project_families, languages, verified_positive_cwes, strict=True))
    if any(type(y) is not int or y not in (0, 1) for y, *_ in rows) or {row[0] for row in rows} != {0, 1}:
        raise ValueError("Both original binary classes are required.")
    if isinstance(threshold, bool) or not 0 <= threshold <= 1 or any(
        isinstance(p, bool) or not isfinite(p) or not 0 <= p <= 1 for _, p, *_ in rows
    ):
        raise ValueError("Scores and the frozen threshold must be probabilities.")
    if any(type(n) is not int or n < 1 for n in
           (min_language_per_class, min_cwe_positives, min_project_families, draws)):
        raise ValueError("Support and bootstrap settings must be positive integers.")
    if any(not isinstance(family, str) or not family.strip() or not isinstance(lang, str) or not lang.strip()
           for _, _, family, lang, _ in rows):
        raise ValueError("Project family and language are required for every record.")
    predictions = [int(row[1] >= threshold) for row in rows]
    by_language, by_cwe = defaultdict(list), defaultdict(list)
    missing_cwe = 0
    for i, (label, score, _, language, cwe) in enumerate(rows):
        by_language[language.strip().casefold()].append((label, score))
        if cwe is not None and (not label or not isinstance(cwe, str) or not cwe.strip()):
            raise ValueError("CWE may only be supplied for a verified positive.")
        if cwe is not None:
            by_cwe[cwe].append(predictions[i])
        elif label:
            missing_cwe += 1

    language_metrics = {}
    for name in sorted(set(by_language) | {"java", "php", "python", "javascript"}):
        values = by_language[name]
        positives = sum(label for label, _ in values)
        negatives = len(values) - positives
        supported = min(positives, negatives) >= min_language_per_class
        stats = _counts_metrics([y for y, _ in values], [p for _, p in values], threshold) if supported else None
        language_metrics[name] = {"positive": positives, "negative": negatives,
                                  "status": "reported" if supported else "insufficient_support", "metrics": stats}
    cwe_metrics = {name: {
        "verified_positives": len(pred), "status": "reported" if len(pred) >= min_cwe_positives else "insufficient_support",
        "recall": sum(pred) / len(pred) if len(pred) >= min_cwe_positives else None,
    } for name, pred in sorted(by_cwe.items())}
    y = [row[0] for row in rows]
    p = [row[1] for row in rows]
    families = [row[2] for row in rows]
    return {
        "metrics": _counts_metrics(y, p, threshold), "threshold": threshold, "per_language": language_metrics,
        "per_cwe_positive_recall_only": cwe_metrics, "positives_missing_verified_cwe": missing_cwe,
        "confidence_limits": _bootstrap(y, predictions, families, draws=draws, seed=seed)
        if len(set(families)) >= min_project_families else None,
        "project_families": len(set(families)), "release_approval": False,
    }
