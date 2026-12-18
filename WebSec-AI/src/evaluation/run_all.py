"""Evaluate the baselines that can be computed without training retired binary classifier.

The in-domain test split is scored after the vectorizer is fit on train.
Juliet is not folded into that score. Track files are exported when the v2
records exist.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from src.evaluation.ablation import write_ablation
from src.evaluation.baselines import error_examples, linear_baselines
from src.evaluation.statistics import bootstrap_macro_f1, paired_comparison, summarize_seeds
from src.io_utils import iter_jsonl
from src.paths import DATA_DIR, REPORTS_DIR


def run_all(splits_dir: Path | None = None) -> dict[str, Any]:
    splits_dir = splits_dir or (DATA_DIR / "v2" / "splits")
    train = _load(splits_dir / "train.jsonl")
    test = _load(splits_dir / "test.jsonl")
    if not train or not test:
        payload = {"status": "not_run", "reason": "v2 train and test files are missing. Migrate and export tracks first."}
        _write(payload)
        return payload
    train_labels = [int(record["vulnerability_label"]) for record in train]
    test_labels = [int(record["vulnerability_label"]) for record in test]
    fitted = linear_baselines(
        [record["source_code"] for record in train],
        train_labels,
        [record["source_code"] for record in test],
        test_labels,
    )
    if fitted["status"] != "computed":
        _write(fitted)
        return fitted
    predictions = {
        "labels": test_labels,
        "sample_ids": [record["sample_id"] for record in test],
        "majority": fitted["majority"]["predictions"],
        "logreg": fitted["tfidf_logreg_balanced"]["predictions"],
        "svm": fitted["tfidf_svm"]["predictions"],
        "logreg_seed_macro_f1": [item["macro_f1"] for item in fitted["tfidf_logreg_seeds"] if item["macro_f1"] is not None],
    }
    report = {
        "status": "computed",
        "protocol": "track_a_in_domain_test",
        "train_samples": len(train),
        "test_samples": len(test),
        "test_used_for_fitting": False,
        "test_used_for_model_selection": False,
        "majority": fitted["majority"]["metrics"],
        "tfidf_logreg_balanced": fitted["tfidf_logreg_balanced"]["metrics"],
        "tfidf_logreg_unbalanced": fitted["tfidf_logreg_unbalanced"]["metrics"],
        "tfidf_svm": fitted["tfidf_svm"]["metrics"],
        "tfidf_logreg_seeds": fitted["tfidf_logreg_seeds"],
        "logreg_seed_summary": summarize_seeds(predictions["logreg_seed_macro_f1"]),
        "majority_bootstrap": bootstrap_macro_f1(test_labels, predictions["majority"]),
        "logreg_bootstrap": bootstrap_macro_f1(test_labels, predictions["logreg"]),
        "majority_versus_logreg": paired_comparison(test_labels, predictions["majority"], predictions["logreg"]),
        "error_analysis_logreg": error_examples(predictions["sample_ids"], test_labels, predictions["logreg"]),
        "static_tools": fitted["static_tools"],
        "codebert_frozen_head": fitted["codebert_frozen_head"],
        "codebert_binary_finetuned": fitted["codebert_binary_finetuned"],
        "codebert_multitask": fitted["codebert_multitask"],
        "hybrid": fitted["hybrid"],
        "juliet_merged_into_this_score": False,
    }
    _write(report)
    prediction_path = REPORTS_DIR / "evaluation" / "baseline_predictions.json"
    prediction_path.write_text(json.dumps(predictions), encoding="utf-8")
    write_ablation(
        {
            "scope": "tfidf_logistic_regression_only",
            "balanced_macro_f1": report["tfidf_logreg_balanced"]["macro_f1"],
            "unbalanced_macro_f1": report["tfidf_logreg_unbalanced"]["macro_f1"],
            "answers_codebert_ablation": False,
        }
    )
    statistical = REPORTS_DIR / "statistical" / "summary.json"
    statistical.parent.mkdir(parents=True, exist_ok=True)
    statistical.write_text(
        json.dumps(
            {
                "majority_bootstrap": report["majority_bootstrap"],
                "logreg_seeds": report["logreg_seed_summary"],
                "majority_versus_logreg": report["majority_versus_logreg"],
                "neural_seeds": {"status": "not_run", "reason": "The multi-task retired binary classifier model was not trained."},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return report


def _load(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [record for _, record, error in iter_jsonl(path) if record and not error and record.get("vulnerability_label") in (0, 1)]


def _write(payload: dict[str, Any]) -> None:
    destination = REPORTS_DIR / "evaluation" / "baselines.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Score majority and TF-IDF baselines. This does not train retired binary classifier.")
    parser.add_argument("--splits", default=None)
    args = parser.parse_args()
    report = run_all(Path(args.splits) if args.splits else None)
    print(report["status"])


if __name__ == "__main__":
    main()
