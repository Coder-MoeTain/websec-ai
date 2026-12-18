"""Exploratory offline baseline comparison on the frozen in-domain split."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import platform
from typing import Any
import warnings

import numpy as np
import sklearn
from sklearn.exceptions import ConvergenceWarning
from sklearn.feature_extraction import DictVectorizer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from src.dataset import split as split_module
from src.evaluation.binary import majority_prediction
from src.io_utils import sha256_file, sha256_text
from src.paths import REPORTS_DIR, SPLITS_DIR

SPLITS = ("train", "validation", "test")
MODELS = ("train_majority", "source_language_only", "raw_code_tfidf")
PRIMARY = "raw_code_tfidf_minus_source_language_only"
MIN_GROUPS = 20
DEFAULT_RESAMPLES = 2000
DEFAULT_SEED = 42


def load_frozen_splits(
    directory: Path,
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, str], dict[str, Any]]:
    """Hash and parse the same bytes; reject known overlap before fitting anything."""
    manifest_bytes = (directory / "split_manifest.json").read_bytes()
    manifest = json.loads(manifest_bytes)
    if not isinstance(manifest, dict) or manifest.get("split_protocol_version") != 2:
        raise ValueError("Expected a split protocol v2 manifest.")
    entries = manifest.get("files")
    if not isinstance(entries, dict):
        raise ValueError("Missing manifest file entries.")

    splits = {}
    split_by_id: dict[str, str] = {}
    split_by_content: dict[str, str] = {}
    audit = {}
    for name in SPLITS:
        raw = (directory / f"{name}.jsonl").read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        entry = entries.get(name)
        if not isinstance(entry, dict) or digest != entry.get("sha256"):
            raise ValueError(f"{name}: file SHA-256 does not match the manifest.")
        rows = [json.loads(line) for line in raw.split(b"\n") if line.strip()]
        if not rows or len(rows) != entry.get("records"):
            raise ValueError(f"{name}: row count does not match the manifest.")
        for line, row in enumerate(rows, 1):
            if not isinstance(row, dict):
                raise ValueError(f"{name} row {line}: expected a JSON object.")
            if (not all(isinstance(row.get(key), str) and row[key].strip()
                        for key in ("sample_id", "source_code", "language"))
                    or type(row.get("label")) is not int or row["label"] not in (0, 1)
                    or type(row.get("synthetic")) is not bool
                    or not isinstance(row.get("provenance"), dict)
                    or not isinstance(row["provenance"].get("source"), str)
                    or not row["provenance"]["source"].strip()):
                raise ValueError(f"{name} row {line}: invalid benchmark fields.")
            sample_id = row["sample_id"]
            if sample_id in split_by_id:
                raise ValueError(f"{name} row {line}: duplicate sample ID.")
            split_by_id[sample_id] = name
            code = row["source_code"].replace("\r\n", "\n").replace("\r", "\n")
            if split_by_content.setdefault(sha256_text(code), name) != name:
                raise ValueError(f"{name} row {line}: exact source content crosses splits.")
        splits[name] = rows
        audit[name] = {
            "sha256": digest,
            "records": len(rows),
            "labels": dict(sorted(Counter(str(row["label"]) for row in rows).items())),
            "by_language": dict(sorted(Counter(row["language"] for row in rows).items())),
            "by_source": dict(sorted(Counter(row["provenance"]["source"] for row in rows).items())),
            "synthetic": sum(row["synthetic"] for row in rows),
        }

    groups, membership = split_module.leakage_groups([row for name in SPLITS for row in splits[name]])
    if any(len({split_by_id[row["sample_id"]] for row in rows}) != 1 for rows in groups.values()):
        raise ValueError("A recorded leakage group crosses splits.")
    if len(groups) != manifest.get("group_count"):
        raise ValueError("Reconstructed leakage group count does not match the manifest.")
    return splits, membership, {
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "protocol_version": manifest["split_protocol_version"],
        "group_count": len(groups),
        "cross_split_leakage_groups": 0,
        "cross_split_exact_source_matches": 0,
        "splits": audit,
    }


def _metadata(row: dict[str, Any]) -> dict[str, str]:
    return {"source": row["provenance"]["source"], "language": row["language"]}


def _predict(train: list[dict[str, Any]], test: list[dict[str, Any]], seed: int) -> dict[str, list[int]]:
    labels = [row["label"] for row in train]
    if len(set(labels)) != 2:
        raise ValueError("Both classes are required in train.")
    predictions = {MODELS[0]: majority_prediction(labels, len(test))}
    inputs = (
        (MODELS[1], DictVectorizer(), [_metadata(row) for row in train], [_metadata(row) for row in test]),
        (MODELS[2], TfidfVectorizer(ngram_range=(1, 2), max_features=40000),
         [row["source_code"] for row in train], [row["source_code"] for row in test]),
    )
    for name, vectorizer, training, testing in inputs:
        model = LogisticRegression(solver="liblinear", C=1.0, class_weight="balanced",
                                   max_iter=500, random_state=seed)
        x_train = vectorizer.fit_transform(training)
        with warnings.catch_warnings():
            warnings.simplefilter("error", ConvergenceWarning)
            model.fit(x_train, labels)
        predictions[name] = model.predict(vectorizer.transform(testing)).tolist()
    return predictions


def _macro_f1(confusion: np.ndarray) -> np.ndarray:
    tn, fp, fn, tp = np.moveaxis(confusion, -1, 0)
    out = np.full(tn.shape, np.nan, dtype=float)
    valid = ((tn + fp) > 0) & ((fn + tp) > 0)
    out[valid] = (tn[valid] / (2 * tn[valid] + fp[valid] + fn[valid])
                  + tp[valid] / (2 * tp[valid] + fp[valid] + fn[valid]))
    return out


def summarize_cohort(
    labels: list[int], predictions: dict[str, list[int]], group_ids: list[str], *,
    resamples: int, seed: int,
) -> dict[str, Any]:
    """Resample whole groups with common draws for all models and contrasts."""
    if not 1 <= resamples <= 50000 or not 0 <= seed < 2**32:
        raise ValueError("Expected 1–50000 resamples and an unsigned 32-bit seed.")
    if (len(labels) != len(group_ids) or set(predictions) != set(MODELS)
            or any(len(values) != len(labels) for values in predictions.values())
            or any(type(value) is not int or value not in (0, 1)
                   for values in (labels, *predictions.values()) for value in values)):
        raise ValueError("The benchmark requires aligned binary labels and predictions for all models.")
    groups, indexes = np.unique(group_ids, return_inverse=True)
    counts = np.zeros((len(groups), len(MODELS), 4), dtype=np.int64)
    truth = np.asarray(labels, dtype=np.int64)
    for model, name in enumerate(MODELS):
        cell = 2 * truth + np.asarray(predictions[name], dtype=np.int64)
        np.add.at(counts[:, model, :], (indexes, cell), 1)
    observed = counts.sum(axis=0)
    points = _macro_f1(observed)
    if len(groups) >= MIN_GROUPS and np.isfinite(points).all():
        rng = np.random.default_rng(seed)
        blocks = []
        # Bound transient memory without changing which complete groups are sampled.
        block_size = max(1, min(64, 65536 // len(groups)))
        for start in range(0, resamples, block_size):
            draw = rng.integers(len(groups), size=(min(block_size, resamples - start), len(groups)))
            blocks.append(_macro_f1(counts[draw].sum(axis=1)))
        samples = np.concatenate(blocks)
        samples = samples[np.isfinite(samples).all(axis=1)]
    else:
        samples = np.empty((0, len(MODELS)))

    def interval(values: np.ndarray, point: float) -> dict[str, Any]:
        bounds = np.quantile(values, [0.025, 0.975]).tolist() if len(values) >= 100 else [None, None]
        return {
            "point": float(point) if np.isfinite(point) else None,
            "lower_95": bounds[0],
            "upper_95": bounds[1],
            "valid_resamples": len(values),
            "status": "computed" if bounds[0] is not None else "insufficient_support",
        }

    return {
        "records": len(labels),
        "groups": len(groups),
        "largest_group": int(np.bincount(indexes).max()) if len(groups) else 0,
        "positive": sum(labels),
        "models": {
            name: {
                "confusion_tn_fp_fn_tp": observed[index].tolist(),
                "macro_f1": interval(samples[:, index], points[index]),
            }
            for index, name in enumerate(MODELS)
        },
        "paired_macro_f1_difference": {
            PRIMARY: interval(samples[:, 2] - samples[:, 1], points[2] - points[1]),
        },
    }


def run_study(directory: Path, *, resamples: int, seed: int) -> dict[str, Any]:
    splits, membership, audit = load_frozen_splits(directory)
    rows = splits["test"]
    predictions = _predict(splits["train"], rows, seed)

    def cohort(indexes: list[int]) -> dict[str, Any]:
        return summarize_cohort(
            [rows[i]["label"] for i in indexes],
            {name: [values[i] for i in indexes] for name, values in predictions.items()},
            [membership[rows[i]["sample_id"]] for i in indexes],
            resamples=resamples, seed=seed,
        )

    return {
        "study": "websec-in-domain-baseline-v1",
        "claim_scope": "exploratory; previously inspected in-domain benchmark, not external validation",
        "dataset": audit,
        "reproducibility": {
            "implementation_sha256": sha256_file(Path(__file__)),
            "grouping_implementation_sha256": sha256_file(Path(split_module.__file__)),
            "python": platform.python_version(),
            "numpy": np.__version__,
            "scikit_learn": sklearn.__version__,
            "seed": seed,
            "requested_resamples": resamples,
            "minimum_groups_for_interval": MIN_GROUPS,
            "minimum_valid_resamples_for_interval": 100,
            "bootstrap_unit": "recorded leakage group, sampled uniformly with replacement",
            "fit_split": "train",
            "validation_used_for_selection": False,
            "logistic_regression": {"solver": "liblinear", "C": 1.0, "class_weight": "balanced", "max_iter": 500},
            "tfidf": {"ngram_range": [1, 2], "max_features": 40000},
        },
        "primary_in_domain_test": cohort(list(range(len(rows)))),
        "sensitivity_nonsynthetic_test_only": cohort([i for i, row in enumerate(rows) if not row["synthetic"]]),
        "not_evaluated": ["retired binary classifier", "Semgrep", "CodeQL", "external_generalization"],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split-dir", type=Path, default=SPLITS_DIR)
    parser.add_argument("--output", type=Path, default=REPORTS_DIR / "research" / "baseline_study.json")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--resamples", type=int, default=DEFAULT_RESAMPLES)
    args = parser.parse_args()
    try:
        report = run_study(args.split_dir, resamples=args.resamples, seed=args.seed)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8", newline="\n") as out:
            out.write(json.dumps(report, indent=2, allow_nan=False) + "\n")
    except (OSError, ValueError, ConvergenceWarning) as exc:
        parser.exit(1, f"Study not published: {exc}\n")
    print(args.output)


if __name__ == "__main__":
    main()
