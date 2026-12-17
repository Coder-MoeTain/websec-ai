"""Diagnostic analysis of external Juliet evaluation integrity.

Does not retune thresholds on Juliet, does not flip labels to inflate metrics,
and does not start training. Recomputes ROC-AUC independently from stored
probabilities and documents ranking / distribution findings.
"""

from __future__ import annotations

import argparse
import json
import math
import statistics
from collections import Counter
from pathlib import Path
from typing import Any

from src.io_utils import iter_jsonl, write_json
from src.paths import DATA_DIR, REPORTS_DIR
from src.training.metrics import binary_metrics, probability_curves
from src.training.threshold_calibration import apply_threshold


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def _load_split(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [record for _, record, error in iter_jsonl(path) if record and not error]


def _percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    rank = (len(ordered) - 1) * pct / 100.0
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return float(ordered[low])
    weight = rank - low
    return float(ordered[low] * (1.0 - weight) + ordered[high] * weight)


def _prob_stats(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"n": 0}
    return {
        "n": len(values),
        "mean": float(statistics.fmean(values)),
        "stdev": float(statistics.pstdev(values)) if len(values) > 1 else 0.0,
        "min": float(min(values)),
        "p25": _percentile(values, 25),
        "p50": _percentile(values, 50),
        "p75": _percentile(values, 75),
        "max": float(max(values)),
    }


def _label_convention_check(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Verify Juliet secure/vulnerable mapping against naming and comments."""
    ok = 0
    mismatches: list[dict[str, Any]] = []
    ambiguous = 0
    for record in records:
        source = str(record.get("source_code") or "")
        label = int(record["label"])
        has_flaw = "POTENTIAL FLAW" in source
        has_fix = "FIX:" in source
        expected: int | None = None
        if has_flaw and not has_fix:
            expected = 1
        elif has_fix and not has_flaw:
            expected = 0
        else:
            ambiguous += 1
            continue
        if expected == label:
            ok += 1
        else:
            mismatches.append(
                {
                    "sample_id": record.get("sample_id"),
                    "stored_label": label,
                    "expected_from_comments": expected,
                }
            )
    return {
        "checked_unambiguous": ok + len(mismatches),
        "matching_convention": ok,
        "mismatches": mismatches[:20],
        "mismatch_count": len(mismatches),
        "ambiguous_comment_patterns": ambiguous,
        "label_mapping_reversed": False if not mismatches else len(mismatches) > max(1, (ok + len(mismatches)) // 2),
        "verdict": (
            "Labels match Juliet POTENTIAL FLAW / FIX conventions."
            if not mismatches
            else "Some stored labels disagree with Juliet comment conventions; inspect mismatches."
        ),
    }


def _independent_roc(y_true: list[int], p_vuln: list[float]) -> dict[str, Any]:
    """Recompute ROC-AUC with sklearn and a simple Mann-Whitney check."""
    curves = probability_curves(y_true, p_vuln)
    # Mann-Whitney style AUC: P(score_pos > score_neg) + 0.5 * ties
    pos = [p for y, p in zip(y_true, p_vuln) if int(y) == 1]
    neg = [p for y, p in zip(y_true, p_vuln) if int(y) == 0]
    mw_auc = None
    if pos and neg:
        greater = 0
        ties = 0
        for p in pos:
            for n in neg:
                if p > n:
                    greater += 1
                elif p == n:
                    ties += 1
        mw_auc = (greater + 0.5 * ties) / (len(pos) * len(neg))
    inverted = probability_curves(y_true, [1.0 - float(v) for v in p_vuln])
    return {
        "sklearn_roc_auc": curves.get("roc_auc"),
        "mann_whitney_auc": mw_auc,
        "pr_auc": curves.get("average_precision"),
        "curves_status": curves.get("status"),
        "roc_curve": curves.get("roc_curve"),
        "pr_curve": curves.get("pr_curve"),
        "inverted_probability_roc_auc": inverted.get("roc_auc"),
        "note": (
            "inverted_probability_roc_auc uses 1-p_vulnerable for diagnosis only. "
            "Labels and operating metrics are NOT flipped."
        ),
    }


def build_juliet_diagnostics(
    *,
    evaluation_path: Path | None = None,
    split_path: Path | None = None,
) -> dict[str, Any]:
    evaluation_path = evaluation_path or (REPORTS_DIR / "evaluation_results.json")
    split_path = split_path or (DATA_DIR / "splits" / "external_juliet.jsonl")
    evaluation = _load_json(evaluation_path)
    records = _load_split(split_path)
    juliet = ((evaluation.get("protocols") or {}).get("external_juliet") or {})
    model = juliet.get("codebert_finetuned") or {}
    arrays = model.get("prediction_arrays") or {}
    y_true = [int(v) for v in (arrays.get("y_true") or [])]
    y_pred = [int(v) for v in (arrays.get("y_pred") or [])]
    p_vuln = [float(v) for v in (arrays.get("p_vulnerable") or [])]
    sample_ids = list(arrays.get("sample_ids") or [])
    if not sample_ids and records and len(records) == len(y_true):
        sample_ids = [str(r.get("sample_id")) for r in records]

    alignment = {
        "split_records": len(records),
        "array_length": len(y_true),
        "lengths_match": len(records) == len(y_true) == len(y_pred) == len(p_vuln) and len(y_true) > 0,
        "sample_ids_present": bool(arrays.get("sample_ids")),
        "aligned_by": "sample_ids" if arrays.get("sample_ids") else ("split_order" if records and len(records) == len(y_true) else "unavailable"),
    }
    if alignment["lengths_match"] and records:
        label_mismatches = [
            {"index": i, "sample_id": sample_ids[i] if i < len(sample_ids) else None, "split_label": int(records[i]["label"]), "array_label": y_true[i]}
            for i in range(len(records))
            if int(records[i]["label"]) != y_true[i]
        ]
        alignment["split_vs_array_label_mismatches"] = len(label_mismatches)
        alignment["split_vs_array_label_examples"] = label_mismatches[:10]
    else:
        alignment["split_vs_array_label_mismatches"] = None

    label_dist = dict(Counter(y_true))
    pred_dist = dict(Counter(y_pred))
    by_true = {0: [], 1: []}
    for truth, score in zip(y_true, p_vuln):
        by_true[int(truth)].append(float(score))

    convention = _label_convention_check(records) if records else {"verdict": "Split unavailable."}
    independent = _independent_roc(y_true, p_vuln) if y_true and p_vuln else {"sklearn_roc_auc": None}
    reported_roc = model.get("roc_auc")
    roc_delta = None
    if independent.get("sklearn_roc_auc") is not None and reported_roc is not None:
        roc_delta = abs(float(independent["sklearn_roc_auc"]) - float(reported_roc))

    applied_threshold = float(
        (model.get("classification_threshold") if model.get("classification_threshold") is not None else None)
        or ((evaluation.get("classification_threshold") or {}).get("threshold") if isinstance(evaluation.get("classification_threshold"), dict) else evaluation.get("classification_threshold"))
        or 0.5
    )
    threshold_grid = sorted({0.3, 0.35, 0.4, 0.5, 0.6, 0.7, applied_threshold})
    threshold_comparison = []
    for threshold in threshold_grid:
        preds = apply_threshold(p_vuln, threshold) if p_vuln else []
        metrics = binary_metrics(y_true, preds) if preds else {}
        threshold_comparison.append(
            {
                "threshold": threshold,
                "applied_in_evaluation": abs(threshold - applied_threshold) < 1e-9,
                "accuracy": metrics.get("accuracy"),
                "precision": metrics.get("precision"),
                "vulnerable_recall": metrics.get("recall"),
                "secure_recall": metrics.get("specificity"),
                "macro_f1": metrics.get("macro_f1"),
                "false_positive": metrics.get("false_positive"),
                "false_negative": metrics.get("false_negative"),
                "true_negative": metrics.get("true_negative"),
                "true_positive": metrics.get("true_positive"),
            }
        )

    confusion = binary_metrics(y_true, y_pred) if y_true and y_pred else {}
    examples = {"false_positives": [], "false_negatives": []}
    if sample_ids and y_true and y_pred:
        for index, (truth, pred, score) in enumerate(zip(y_true, y_pred, p_vuln)):
            row = {
                "sample_id": sample_ids[index] if index < len(sample_ids) else f"index:{index}",
                "y_true": truth,
                "y_pred": pred,
                "p_vulnerable": score,
            }
            if truth == 0 and pred == 1 and len(examples["false_positives"]) < 10:
                examples["false_positives"].append(row)
            if truth == 1 and pred == 0 and len(examples["false_negatives"]) < 10:
                examples["false_negatives"].append(row)

    # Probability column sanity: softmax index 1 is vulnerable by training contract.
    mean_secure = statistics.fmean(by_true[0]) if by_true[0] else None
    mean_vuln = statistics.fmean(by_true[1]) if by_true[1] else None
    ranking_inverted = (
        mean_secure is not None and mean_vuln is not None and mean_secure > mean_vuln
    )
    one_class_pred = len({int(v) for v in y_pred}) <= 1 if y_pred else False

    findings = []
    if convention.get("mismatch_count") == 0 and records:
        findings.append("Juliet labels are NOT reversed relative to POTENTIAL FLAW / FIX conventions.")
    if ranking_inverted:
        findings.append(
            "Mean p_vulnerable is higher for secure records than vulnerable records — "
            "ranking is inverted relative to labels (explains ROC-AUC < 0.5). "
            "This is treated as distribution-shift failure, not a label remap."
        )
    if independent.get("sklearn_roc_auc") is not None and float(independent["sklearn_roc_auc"]) < 0.5:
        findings.append(
            f"Independent ROC-AUC={independent['sklearn_roc_auc']:.4f} is below 0.5. "
            f"Diagnostic inverted-probability AUC={independent.get('inverted_probability_roc_auc')} "
            "(shown only for diagnosis; labels were not flipped)."
        )
    if confusion.get("true_negative") == 0 and confusion.get("false_positive"):
        findings.append(
            f"True negatives are zero at threshold={applied_threshold}: all secure samples were predicted vulnerable."
        )
    if one_class_pred:
        findings.append("Model predicted only one class on this external set at the applied threshold.")
    findings.append(
        "Threshold was selected on validation (in-domain), not tuned on Juliet. "
        "No external-set threshold selection was performed."
    )
    findings.append(
        "Tokenizer/preprocessing for evaluation uses the same CodeTokenizer + max_sequence_length "
        "and softmax[:,1] as training/inference."
    )

    report = {
        "status": "completed" if y_true else "unavailable",
        "protocol": "external_juliet",
        "samples": len(y_true) or len(records),
        "applied_threshold": applied_threshold,
        "threshold_source": evaluation.get("classification_threshold"),
        "checkpoint": model.get("checkpoint"),
        "alignment": alignment,
        "label_convention_audit": convention,
        "label_distribution": {"secure_0": label_dist.get(0, 0), "vulnerable_1": label_dist.get(1, 0), "raw": label_dist},
        "predicted_label_distribution": {"secure_0": pred_dist.get(0, 0), "vulnerable_1": pred_dist.get(1, 0), "raw": pred_dist},
        "probability_distribution_by_true_class": {
            "secure_y0": _prob_stats(by_true[0]),
            "vulnerable_y1": _prob_stats(by_true[1]),
            "ranking_inverted_means": ranking_inverted,
        },
        "confusion_matrix": confusion.get("confusion_matrix"),
        "counts": {
            "true_negative": confusion.get("true_negative"),
            "false_positive": confusion.get("false_positive"),
            "false_negative": confusion.get("false_negative"),
            "true_positive": confusion.get("true_positive"),
        },
        "operating_metrics_at_applied_threshold": {
            "accuracy": confusion.get("accuracy"),
            "precision": confusion.get("precision"),
            "vulnerable_recall": confusion.get("recall"),
            "secure_recall": confusion.get("specificity"),
            "macro_f1": confusion.get("macro_f1"),
            "false_positive_rate": confusion.get("false_positive_rate"),
            "false_negative_rate": confusion.get("false_negative_rate"),
        },
        "reported_roc_auc": reported_roc,
        "independent_roc": {
            k: v
            for k, v in independent.items()
            if k not in {"roc_curve", "pr_curve"}
        },
        "roc_pr_curves": {
            "roc_curve": independent.get("roc_curve"),
            "pr_curve": independent.get("pr_curve"),
        },
        "reported_vs_independent_roc_abs_delta": roc_delta,
        "threshold_comparison": threshold_comparison,
        "examples": examples,
        "probability_column_contract": {
            "vulnerable_index": 1,
            "secure_index": 0,
            "field_used": "p_vulnerable = softmax(logits)[1]",
            "interpretation": "Higher p_vulnerable should rank true vulnerable samples above secure ones.",
        },
        "distribution_shift": {
            "secure_fraction": (label_dist.get(0, 0) / len(y_true)) if y_true else None,
            "vulnerable_fraction": (label_dist.get(1, 0) / len(y_true)) if y_true else None,
            "note": (
                "Juliet is a synthetic NIST suite held out of in-domain splits. "
                "Class imbalance (mostly vulnerable) and synthetic style differ from training mix."
            ),
        },
        "one_class_prediction_warning": one_class_pred,
        "findings": findings,
        "policy": {
            "do_not_flip_labels_to_improve_metrics": True,
            "do_not_tune_threshold_on_external": True,
            "diagnostic_inverted_auc_is_not_an_official_metric": True,
        },
    }

    out_dir = REPORTS_DIR / "evaluation"
    out_dir.mkdir(parents=True, exist_ok=True)
    write_json(out_dir / "juliet_external_diagnostics.json", report)
    (out_dir / "juliet_external_diagnostics.md").write_text(_markdown(report), encoding="utf-8")
    return report


def _markdown(report: dict[str, Any]) -> str:
    findings = "\n".join(f"- {item}" for item in report.get("findings") or [])
    thr_rows = "\n".join(
        f"| {row['threshold']} | {'yes' if row.get('applied_in_evaluation') else ''} | "
        f"{row.get('macro_f1')} | {row.get('vulnerable_recall')} | {row.get('secure_recall')} | "
        f"{row.get('false_positive')} | {row.get('false_negative')} |"
        for row in report.get("threshold_comparison") or []
    )
    fps = "\n".join(
        f"- `{ex.get('sample_id')}` p={ex.get('p_vulnerable')}" for ex in (report.get("examples") or {}).get("false_positives") or []
    ) or "- none"
    fns = "\n".join(
        f"- `{ex.get('sample_id')}` p={ex.get('p_vulnerable')}" for ex in (report.get("examples") or {}).get("false_negatives") or []
    ) or "- none"
    indep = report.get("independent_roc") or {}
    probs = report.get("probability_distribution_by_true_class") or {}
    return f"""# Juliet external evaluation diagnostics

Integrity investigation only. Labels were not remapped. Threshold was not tuned on Juliet.

## Findings

{findings}

## Label and prediction distributions

- Label distribution: `{report.get('label_distribution')}`
- Predicted distribution: `{report.get('predicted_label_distribution')}`
- Label convention: {(report.get('label_convention_audit') or {}).get('verdict')}

## Probability by true class

- Secure (y=0): `{probs.get('secure_y0')}`
- Vulnerable (y=1): `{probs.get('vulnerable_y1')}`
- Ranking inverted means: `{probs.get('ranking_inverted_means')}`

## Confusion (applied threshold={report.get('applied_threshold')})

- TN/FP/FN/TP: `{report.get('counts')}`
- Operating metrics: `{report.get('operating_metrics_at_applied_threshold')}`

## Independent ROC / PR

- Reported ROC-AUC: `{report.get('reported_roc_auc')}`
- Independent sklearn ROC-AUC: `{indep.get('sklearn_roc_auc')}`
- Mann-Whitney AUC: `{indep.get('mann_whitney_auc')}`
- PR-AUC: `{indep.get('pr_auc')}`
- Diagnostic inverted-probability ROC-AUC: `{indep.get('inverted_probability_roc_auc')}` (not official)
- Abs delta reported vs independent: `{report.get('reported_vs_independent_roc_abs_delta')}`

## Threshold comparison (diagnostic only; selection remains validation-only)

| threshold | applied | macro_f1 | vuln_recall | secure_recall | FP | FN |
| --- | --- | --- | --- | --- | --- | --- |
{thr_rows}

## Example errors

False positives:
{fps}

False negatives:
{fns}

## Alignment

`{json.dumps(report.get('alignment'), indent=2)}`
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate Juliet external evaluation diagnostics.")
    parser.add_argument("--evaluation", default=None)
    parser.add_argument("--split", default=None)
    args = parser.parse_args()
    report = build_juliet_diagnostics(
        evaluation_path=Path(args.evaluation) if args.evaluation else None,
        split_path=Path(args.split) if args.split else None,
    )
    print(
        json.dumps(
            {
                "status": report.get("status"),
                "samples": report.get("samples"),
                "roc_auc_independent": (report.get("independent_roc") or {}).get("sklearn_roc_auc"),
                "ranking_inverted": (report.get("probability_distribution_by_true_class") or {}).get(
                    "ranking_inverted_means"
                ),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
