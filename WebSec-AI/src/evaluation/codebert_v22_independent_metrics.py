"""Paired project-family inference for a sealed comparative evaluation."""

from collections import Counter

import numpy as np

from src.evaluation.codebert_v2_holdout_metrics import _counts_metrics


def _divide(a, b):
    return np.divide(a, b, where=b != 0, out=np.full(np.broadcast_shapes(np.shape(a), np.shape(b)), np.nan))


def _weighted(y, p, weights, threshold):
    """Metrics under integer row multiplicities; equal scores are one rank group."""
    pred = p >= threshold
    counts = np.stack([weights[:, (2 * y + pred) == k].sum(axis=1) for k in range(4)], axis=1)
    tn, fp, fn, tp = counts.astype(float).T
    order = np.argsort(-p, kind="stable")
    groups = np.r_[0, np.flatnonzero(p[order][1:] != p[order][:-1]) + 1]
    w = weights[:, order]
    positive = np.add.reduceat(w * y[order], groups, axis=1)
    negative = np.add.reduceat(w * (1 - y[order]), groups, axis=1)
    cumulative_pos, cumulative_neg = positive.cumsum(axis=1), negative.cumsum(axis=1)
    totals_pos, totals_neg = cumulative_pos[:, -1:], cumulative_neg[:, -1:]
    recall_step = _divide(positive, totals_pos)
    precision_step = _divide(cumulative_pos, cumulative_pos + cumulative_neg)
    precision_step = np.where(np.isnan(precision_step), 1.0, precision_step)
    prior_precision = np.c_[np.ones(len(weights)), precision_step[:, :-1]]
    both = (totals_pos[:, 0] > 0) & (totals_neg[:, 0] > 0)
    return {
        "accuracy": _divide(tn + tp, tn + fp + fn + tp), "precision": _divide(tp, tp + fp),
        "recall": _divide(tp, tp + fn), "specificity": _divide(tn, tn + fp),
        "f1": _divide(2 * tp, 2 * tp + fp + fn),
        "macro_f1": (_divide(2 * tp, 2 * tp + fp + fn) + _divide(2 * tn, 2 * tn + fp + fn)) / 2,
        "mcc": _divide(tp * tn - fp * fn, np.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))),
        "false_positive_rate": _divide(fp, fp + tn), "false_negative_rate": _divide(fn, fn + tp),
        "roc_auc": _divide((positive * (totals_neg - cumulative_neg + negative / 2)).sum(axis=1),
                           totals_pos[:, 0] * totals_neg[:, 0]),
        "average_precision": np.where(both, (recall_step * precision_step).sum(axis=1), np.nan),
        "pr_auc_trapezoidal": np.where(both, (recall_step * (precision_step + prior_precision) / 2).sum(axis=1), np.nan),
    }


def paired_results(rows, thresholds, protocol):
    """Evaluate every variant on the same verified rows and paired cluster draws."""
    if not rows:
        raise ValueError("No verified comparison rows.")
    y = np.array([r["label"] for r in rows], dtype=int)
    family, indices = np.unique([r["family"] for r in rows], return_inverse=True)
    p = {name: np.array([r["scores"][name.split("@", 1)[0]] for r in rows]) for name in thresholds}
    draws = protocol["bootstrap_draws"]
    rng = np.random.default_rng(protocol["bootstrap_seed"])
    replicates = {name: {} for name in p}
    for offset in range(0, draws, 64):
        samples = rng.integers(len(family), size=(min(64, draws - offset), len(family)))
        multipliers = np.stack([np.bincount(ids, minlength=len(family)) for ids in samples])
        weights = multipliers[:, indices]
        for name, scores in p.items():
            for key, dist in _weighted(y, scores, weights, thresholds[name]).items():
                replicates[name].setdefault(key, []).append(dist)

    def interval(dist):
        finite = dist[np.isfinite(dist)]
        enough = len(finite) >= draws * protocol["minimum_valid_draw_fraction"]
        return {"valid_draws": len(finite), "interval_95": np.quantile(finite, (.025, .975)).tolist() if enough else None}

    flat = {name: {metric: np.concatenate(parts) for metric, parts in by_metric.items()}
            for name, by_metric in replicates.items()}
    overall = {name: {"threshold": thresholds[name], "metrics": _counts_metrics(y.tolist(), probs.tolist(), thresholds[name]),
                      "confidence_limits": {metric: interval(values) for metric, values in flat[name].items()}}
               for name, probs in p.items()}
    estimates = overall["sliding_max"]
    contrasts = {}
    for comparator in ("head", "sliding_mean", "functions", "hybrid"):
        contrasts[comparator] = {
            metric: {"estimate": estimates["metrics"][metric] - overall[comparator]["metrics"][metric],
                     **interval(flat["sliding_max"][metric] - flat[comparator][metric])}
            for metric in ("mcc", "macro_f1")
        }
    slices = {}
    languages = np.array([r["language"] for r in rows])
    for language in sorted(set(languages) | {"java", "php", "python", "javascript"}):
        subset = languages == language
        count = Counter(y[subset].tolist())
        families = {k: len(set(indices[subset & (y == k)])) for k in (0, 1)}
        supported = (min(count[0], count[1]) >= protocol["min_language_per_class"]
                     and min(families.values()) >= protocol["min_language_families_per_class"])
        slices[language] = {
            "counts": {k: count[k] for k in (0, 1)}, "families_by_class": families,
            "status": "REPORTED" if supported else "INSUFFICIENT_EVIDENCE",
            "metrics": {name: _counts_metrics(y[subset].tolist(), probs[subset].tolist(), thresholds[name])
                        for name, probs in p.items()} if supported else None,
        }

    def errors(selected):
        if not selected:
            return {"rows": 0}
        return {"rows": len(selected), "by_policy": {
            name: {"false_positives": sum(r["label"] == 0 and r["scores"][name.split("@")[0]] >= cut for r in selected),
                   "false_negatives": sum(r["label"] == 1 and r["scores"][name.split("@")[0]] < cut for r in selected)}
            for name, cut in thresholds.items()
        }}

    return {"overall": overall, "paired_sliding_max_minus_comparator": contrasts, "by_language": slices,
            "error_counts": {"head_truncated": errors([r for r in rows if r["head_truncated"]]),
                             "head_untruncated": errors([r for r in rows if not r["head_truncated"]]),
                             "function_fallback": errors([r for r in rows if r["function_fallback"]]),
                             "functions_found": errors([r for r in rows if not r["function_fallback"]])},
            "bootstrap": {"unit": "project_family", "method": "paired percentile", "draws": draws,
                          "seed": protocol["bootstrap_seed"], "families": len(family),
                          "minimum_valid_fraction": protocol["minimum_valid_draw_fraction"]}}
