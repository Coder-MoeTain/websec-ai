"""Offline syntax ablation and retrospective comparison against pinned retired binary classifier predictions."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import platform
from typing import Any
import warnings

from sklearn.exceptions import ConvergenceWarning
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from src.dataset import code_norm, split
from src.evaluation import baseline_study as baseline
from src.io_utils import sha256_file, sha256_text
from src.paths import REPORTS_DIR, SPLITS_DIR

CHECKPOINT = "88be9ab1defade4c3e5261333a8dc807a8e061c0476c16e1936ababa3e380197"
RUN = "eval-20261210T043434Z-41a6d93f"
EVALUATION_SHA = "ea855e033af50b7fc360d1f98d74bee77d515578570e6c38d83c4010e2b40f51"
THRESHOLD_SHA = "e83b3fd963f4f1c3e6f3b3e2003c2141a2d92f6283ca4fe3507390970aecf73b"
OPERATING_POINT = 0.45
LANGUAGES = ("java", "javascript", "php", "python")


def _pinned_json(path: Path, expected_sha: str) -> dict[str, Any]:
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_sha:
        raise ValueError(f"{path.name}: archived artifact hash mismatch.")
    return json.loads(raw)


def archive_predictions(evaluation_path: Path, threshold_path: Path, rows: list[dict],
                        audit: dict) -> list[int]:
    """Reconstruct labels only from metadata-verified, row-aligned historical probabilities."""
    evaluation = _pinned_json(evaluation_path, EVALUATION_SHA)
    selected = _pinned_json(threshold_path, THRESHOLD_SHA)
    fields = {
        "threshold": OPERATING_POINT,
        "checkpoint_sha256": CHECKPOINT,
        "dataset_manifest_sha256": audit["manifest_sha256"],
        "validation_sha256": audit["splits"]["validation"]["sha256"],
        "config_sha256": selected["config_sha256"],
        "label_mapping": {"0": "secure", "1": "vulnerable"},
        "model_version": f"retired-binary-{CHECKPOINT}",
        "input_policy": "source_only",
        "criterion": "maximize_validation_f1",
    }
    bound = evaluation["classification_threshold"]
    if (evaluation["evaluation_id"] != RUN or evaluation["checkpoint_sha256"] != CHECKPOINT
            or evaluation["dataset_manifest_sha256"] != audit["manifest_sha256"]
            or evaluation["test_split_sha256"] != audit["splits"]["test"]["sha256"]
            or selected["split"] != "validation" or bound["accepted"] is not True
            or any(item.get(key) != value for item in (bound, selected) for key, value in fields.items())):
        raise ValueError("Archived retired binary classifier evaluation does not bind to these splits and validation threshold.")
    model = evaluation["protocols"]["in_domain"]["codebert_finetuned"]
    arrays = model["prediction_arrays"]
    probabilities = arrays["p_vulnerable"]
    if (model["status"] != "scored" or model["checkpoint_sha256"] != CHECKPOINT
            or model["classification_threshold"] != OPERATING_POINT
            or model["samples"] != len(rows) or len(probabilities) != len(rows)
            or arrays["sample_ids"] != [row["sample_id"] for row in rows]
            or arrays["y_true"] != [row["label"] for row in rows]
            or any(type(p) not in (float, int) or not 0 <= p <= 1 for p in probabilities)):
        raise ValueError("Archived retired binary classifier prediction rows or probabilities do not align with the frozen test.")
    labels = [int(p >= OPERATING_POINT) for p in probabilities]
    if labels != arrays["y_pred"]:
        raise ValueError("Archived retired binary classifier labels disagree with the bound validation threshold.")
    return labels


def syntax_tokens(source: str, language: str) -> list[str] | None:
    """Emit grammar node kinds only; a parse with errors is excluded, never scanned as raw text."""
    if language not in LANGUAGES or (parser := code_norm._parser_for(language)) is None:
        raise ValueError(f"Required grammar is unavailable for {language}.")
    raw = source.encode("utf-8")
    root = parser.parse(raw).root_node
    if language == "php" and not source.lstrip("\ufeff \t\r\n").startswith("<?"):
        # Prefer parsing bare snippets as PHP, including when a string contains a tag.
        # If the source is a template with markup before its opening tag, keep the
        # original tree. A markup-only tree is never treated as parsed PHP.
        tagged = parser.parse(b"<?php\n" + raw).root_node
        if not tagged.has_error or not any(node.type == "php_tag" for node in root.children):
            root = tagged
    if root.has_error:
        return None
    tokens = []
    stack = list(reversed(root.children))
    while stack:
        node = stack.pop()
        kind = node.type
        if "comment" in kind:
            continue
        if "identifier" in kind or kind in {"name", "variable_name"}:
            tokens.append("IDENTIFIER")
        elif "string" in kind or "literal" in kind or kind in {"integer", "float", "number", "text"}:
            tokens.append("LITERAL")
        else:
            # The type is supplied by the grammar, not taken from node.text. Hex
            # encodes punctuation as indivisible tokens for the TF-IDF tokenizer.
            tokens.append("K" + kind.encode("utf-8").hex())
            stack.extend(reversed(node.children))
    return tokens or None


def _clean(rows: list[dict]) -> tuple[list[int], list[str], dict[str, dict[str, int]]]:
    included, documents = [], []
    counts = {"included": Counter(), "excluded": Counter()}
    for index, row in enumerate(rows):
        language = row["language"]
        tokens = syntax_tokens(row["source_code"], language)
        if tokens is None:
            counts["excluded"][language] += 1
        else:
            counts["included"][language] += 1
            included.append(index)
            documents.append(" ".join(tokens))
    return included, documents, {key: dict(sorted(tally.items())) for key, tally in counts.items()}


def fit_syntax(training: list[str], labels: list[int], testing: list[str], seed: int) -> list[int]:
    vectorizer = TfidfVectorizer(tokenizer=str.split, token_pattern=None, lowercase=False,
                                 ngram_range=(1, 2), max_features=40000)
    features = vectorizer.fit_transform(training)
    model = LogisticRegression(solver="liblinear", C=1.0, class_weight="balanced",
                               max_iter=500, random_state=seed)
    with warnings.catch_warnings():
        warnings.simplefilter("error", ConvergenceWarning)
        model.fit(features, labels)
    return model.predict(vectorizer.transform(testing)).tolist()


def _compare(rows: list[dict], membership: dict[str, str], majority: list[int],
             left: tuple[str, list[int]], right: tuple[str, list[int]]) -> dict[str, Any]:
    names = (baseline.MODELS[0], left[0], right[0])
    summary = baseline.summarize_cohort(
        [row["label"] for row in rows],
        dict(zip(baseline.MODELS, (majority, left[1], right[1]), strict=True)),
        [membership[row["sample_id"]] for row in rows],
        resamples=baseline.DEFAULT_RESAMPLES, seed=baseline.DEFAULT_SEED,
    )
    summary["models"] = dict(zip(names, summary["models"].values(), strict=True))
    difference = summary["paired_macro_f1_difference"].pop(baseline.PRIMARY)
    summary["paired_macro_f1_difference"][f"{right[0]}_minus_{left[0]}"] = difference
    return summary


def run_study(split_dir: Path, evaluation: Path, threshold: Path) -> dict[str, Any]:
    splits, membership, audit = baseline.load_frozen_splits(split_dir)
    historical = archive_predictions(evaluation, threshold, splits["test"], audit)
    seed = baseline.DEFAULT_SEED
    raw_predictions = baseline._predict(splits["train"], splits["test"], seed)
    train_keep, syntax_train, train_coverage = _clean(splits["train"])
    test_keep, syntax_test, test_coverage = _clean(splits["test"])
    clean_train = [splits["train"][i] for i in train_keep]
    clean_test = [splits["test"][i] for i in test_keep]
    if not clean_test:
        raise ValueError("No parseable test records for a matched ablation.")
    clean_raw = baseline._predict(clean_train, clean_test, seed)
    masked = fit_syntax(syntax_train, [row["label"] for row in clean_train], syntax_test, seed)
    results = {
        "syntax_ablation_same_parseable_train_and_test": _compare(
            clean_test, membership, clean_raw[baseline.MODELS[0]],
            ("raw_code_tfidf", clean_raw[baseline.MODELS[2]]), ("syntax_only_tfidf", masked),
        ),
        "historical_codebert_same_frozen_test": _compare(
            splits["test"], membership, raw_predictions[baseline.MODELS[0]],
            ("raw_code_tfidf", raw_predictions[baseline.MODELS[2]]), ("archived_codebert", historical),
        ),
        "parse_coverage": {"train": train_coverage, "test": test_coverage},
    }
    return {
        "study": "websec-in-domain-shortcuts-v1",
        "scope": "exploratory; no independent cohort or fresh retired binary classifier inference",
        "dataset": audit,
        "archived_codebert": {
            "evaluation_id": RUN, "checkpoint_sha256": CHECKPOINT, "threshold": OPERATING_POINT,
            "report_sha256": EVALUATION_SHA, "threshold_sha256": THRESHOLD_SHA,
            "inference_rerun": False,
        },
        "reproducibility": {
            "os": platform.system(), "python": platform.python_version(),
            "dependencies": {
                name: version(name)
                for name in ("numpy", "scikit-learn", "tree-sitter", *(f"tree-sitter-{lang}" for lang in LANGUAGES))
            },
            "implementation_sha256": {
                Path(path).name: sha256_file(Path(path))
                for path in (__file__, baseline.__file__, code_norm.__file__, split.__file__)
            },
            "bootstrap_seed": seed,
            "bootstrap_resamples": baseline.DEFAULT_RESAMPLES,
        },
        "result_sha256": sha256_text(json.dumps(results, sort_keys=True, separators=(",", ":"), allow_nan=False)),
        "results": results,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split-dir", type=Path, default=SPLITS_DIR)
    parser.add_argument("--evaluation", type=Path, default=REPORTS_DIR / "web/evaluations" / RUN / "report.json")
    parser.add_argument("--threshold", type=Path, default=REPORTS_DIR / "evaluation/model_versions"
                        / f"retired-binary-{CHECKPOINT}" / "selected_threshold.json")
    parser.add_argument("--output", type=Path, default=REPORTS_DIR / "research/shortcut_study.json")
    args = parser.parse_args()
    try:
        report = run_study(args.split_dir, args.evaluation, args.threshold)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8", newline="\n") as out:
            out.write(json.dumps(report, indent=2, allow_nan=False) + "\n")
    except (OSError, ValueError, KeyError, TypeError, ConvergenceWarning) as exc:
        parser.exit(1, f"Study not published: {exc}\n")
    print(f"{args.output} results_sha256={report['result_sha256']}")


if __name__ == "__main__":
    main()
