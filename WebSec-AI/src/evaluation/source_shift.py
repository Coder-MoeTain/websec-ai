"""Exploratory leave-one-collection-family-out study with a matched training control."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from importlib.metadata import version
import json
from pathlib import Path
import platform
from typing import Any

import numpy as np
from sklearn.exceptions import ConvergenceWarning

from src.dataset import code_norm, split
from src.evaluation import baseline_study, shortcut_study
from src.io_utils import sha256_file, sha256_text
from src.paths import REPORTS_DIR, SPLITS_DIR

SEED = 42
RESAMPLES = 2000
MIN_GROUPS = 20
MIN_GROUPS_PER_CLASS = 5
ARMS = ("raw_withheld", "syntax_withheld", "raw_matched", "syntax_matched")


@dataclass(frozen=True)
class Sample:
    record: dict[str, Any]
    group: str
    syntax: str

    @property
    def label(self) -> int:
        return self.record["label"]


def collection(row: dict) -> str:
    source = row["provenance"]["source"]
    if source in {"owasp-benchmark", "owasp-benchmark-python"}:
        return "owasp-benchmark-family"
    return source


def _project(row: dict) -> str:
    value = row["provenance"].get("project_id")
    return value.strip().casefold() if isinstance(value, str) else ""


def _prepare(rows: list[dict], membership: dict[str, str]) -> tuple[list[Sample], dict[str, int]]:
    eligible = []
    loss: Counter[str] = Counter()
    for row in rows:
        if row["synthetic"]:
            loss["synthetic"] += 1
            continue
        tokens = shortcut_study.syntax_tokens(row["source_code"], row["language"])
        if tokens is None:
            loss[f"parse_excluded/{collection(row)}/{row['language']}"] += 1
            continue
        eligible.append(Sample(row, membership[row["sample_id"]], " ".join(tokens)))
    return eligible, dict(sorted(loss.items()))


def withheld_groups(
    family: str, all_rows: list[dict], training: list[dict], membership: dict[str, str],
) -> set[str]:
    """Resolve recorded project links before parsing or dropping synthetic records."""
    projects = {_project(row) for row in all_rows if collection(row) == family} - {""}
    return {
        membership[row["sample_id"]]
        for row in training
        if collection(row) == family or (_project(row) and _project(row) in projects)
    }


def _by_signature(samples: list[Sample]) -> dict[tuple[tuple[str, int], ...], list[str]]:
    groups: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for s in samples:
        groups[s.group].append((s.record["language"], s.label))
    signatures: dict[tuple[tuple[str, int], ...], list[str]] = defaultdict(list)
    for group, cells in sorted(groups.items()):
        signatures[tuple(sorted(cells))].append(group)
    return signatures


def matched_control(pool: list[Sample], withheld: list[Sample], *, favor_collection: str | None = None) -> list[Sample]:
    """Match complete eligible groups, optionally maximizing target-family rows."""
    slots, candidates = _by_signature(withheld), _by_signature(pool)
    rng = np.random.default_rng(SEED)
    target_rows = Counter(s.group for s in pool if collection(s.record) == favor_collection)
    chosen: set[str] = set()
    for sig, groups in sorted(slots.items()):
        available = candidates.get(sig, [])
        if len(available) < len(groups):
            raise ValueError("The matched training pool does not contain its withheld subset.")
        if favor_collection is None:
            chosen.update(rng.choice(available, size=len(groups), replace=False).tolist())
        else:
            # Shuffle only to break ties. Each signature has an independent
            # quota, so selecting its highest exposure groups yields the maximum.
            ranked = sorted(rng.permutation(available).tolist(), key=lambda key: -target_rows[key])
            chosen.update(ranked[:len(groups)])
    return [sample for sample in pool if sample.group in chosen]


def _fit(train: list[Sample], test: list[Sample]) -> tuple[list[int], list[int]]:
    raw = baseline_study._predict([s.record for s in train], [s.record for s in test], SEED)
    syntax = shortcut_study.fit_syntax(
        [s.syntax for s in train], [s.label for s in train], [s.syntax for s in test], SEED,
    )
    return raw[baseline_study.MODELS[2]], syntax


def paired_results(test: list[Sample], arms: tuple[list[int], ...], *, exposure: bool) -> dict:
    if len(arms) != len(ARMS) or any(
        len(pred) != len(test) or any(type(value) is not int or value not in (0, 1) for value in pred)
        for pred in arms
    ):
        raise ValueError("All four study arms must predict the same test records using binary labels.")
    groups, indexes = np.unique([s.group for s in test], return_inverse=True)
    counts = np.zeros((len(groups), len(arms), 4), dtype=np.int64)
    truth = 2 * np.asarray([s.label for s in test], dtype=np.int64)
    for i, pred in enumerate(arms):
        np.add.at(counts[:, i], (indexes, truth + np.asarray(pred, dtype=np.int64)), 1)

    by_class = [int(np.count_nonzero(counts[:, 0, start:start + 2].sum(axis=1))) for start in (0, 2)]
    point = baseline_study._macro_f1(counts.sum(axis=0))
    draws = np.empty((0, len(arms)))
    if len(groups) >= MIN_GROUPS and min(by_class) >= MIN_GROUPS_PER_CLASS:
        rng = np.random.default_rng(SEED)
        blocks = []
        block = max(1, min(64, 65536 // len(groups)))
        for start in range(0, RESAMPLES, block):
            sampled = rng.integers(len(groups), size=(min(block, RESAMPLES - start), len(groups)))
            blocks.append(baseline_study._macro_f1(counts[sampled].sum(axis=1)))
        draws = np.concatenate(blocks)
        draws = draws[np.isfinite(draws).all(axis=1)]

    def ci(value: float, samples: np.ndarray) -> dict:
        low, high = (np.quantile(samples, [0.025, 0.975]).tolist()
                     if len(samples) >= 0.95 * RESAMPLES else (None, None))
        return {"macro_f1": float(value) if np.isfinite(value) else None,
                "lower_95": low, "upper_95": high, "valid_resamples": len(samples)}

    # Positive means syntax retained more of its control performance than raw
    # retained of its own. This is not absolute superiority on the withheld test.
    def retention(metrics: np.ndarray) -> np.ndarray:
        return (metrics[..., 1] - metrics[..., 3]) - (metrics[..., 0] - metrics[..., 2])

    return {
        "test_groups": len(groups),
        "test_groups_with_class": {"0": by_class[0], "1": by_class[1]},
        "arms": {
            arm: ci(point[i], draws[:, i])
            for i, arm in enumerate(ARMS)
        },
        "syntax_relative_retention": (
            {"status": "NO_TARGET_EXPOSURE_IN_CONTROL"} if not exposure
            else {"status": "EXPLORATORY" if len(draws) >= 0.95 * RESAMPLES else "DESCRIPTIVE_ONLY",
                  **ci(float(retention(point)), retention(draws))}
        ),
    }


def _composition(samples: list[Sample]) -> dict:
    return {
        "records": len(samples),
        "groups": len({sample.group for sample in samples}),
        "by_collection": dict(sorted(Counter(collection(s.record) for s in samples).items())),
        "by_language": dict(sorted(Counter(s.record["language"] for s in samples).items())),
        "by_class": dict(sorted(Counter(str(s.label) for s in samples).items())),
        "selection_sha256": sha256_text("\n".join(sorted(s.record["sample_id"] for s in samples))),
    }


def run_study(directory: Path) -> dict:
    splits, membership, dataset = baseline_study.load_frozen_splits(directory)
    frozen_rows = [row for rows in splits.values() for row in rows]
    training, train_loss = _prepare(splits["train"], membership)
    testing, test_loss = _prepare(splits["test"], membership)
    folds = {}
    for family in sorted({collection(row) for row in splits["test"] if not row["synthetic"]}):
        excluded = withheld_groups(family, frozen_rows, splits["train"], membership)
        eligible = [s for s in training if s.group not in excluded]
        cohort = [s for s in testing if collection(s.record) == family]
        control = matched_control(training, eligible)
        maximum = matched_control(training, eligible, favor_collection=family)
        exposure = sum(collection(s.record) == family for s in control)
        max_exposure = sum(collection(s.record) == family for s in maximum)
        entry = {
            "withheld_training": _composition(eligible),
            "matched_training": _composition(control),
            "matched_training_target_records": exposure,
            "maximum_exposure_training": _composition(maximum),
            "maximum_exposure_training_target_records": max_exposure,
            "test": _composition(cohort),
        }
        if {s.label for s in eligible} != {0, 1} or {s.label for s in cohort} != {0, 1}:
            entry["status"] = "INSUFFICIENT_CLASS_SUPPORT"
        else:
            entry["status"] = "SCORED"
            withheld_arms = _fit(eligible, cohort)
            control_arms = _fit(control, cohort) if control != eligible else withheld_arms
            entry.update(paired_results(cohort, withheld_arms + control_arms, exposure=exposure > 0))
            if maximum == eligible:
                max_arms = withheld_arms
            elif maximum == control:
                max_arms = control_arms
            else:
                max_arms = _fit(maximum, cohort)
            entry["maximum_exposure_sensitivity"] = paired_results(
                cohort, withheld_arms + max_arms, exposure=max_exposure > 0,
            )
        folds[family] = entry
    results = {"folds": folds, "exclusions": {"train": train_loss, "test": test_loss}}
    return {
        "study": "websec-collection-shift-v2",
        "scope": "exploratory on previously inspected benchmarks; not temporal, externally blinded, or a scanner comparison",
        "dataset": dataset,
        "design": {
            "fit_split": "train", "score_split": "test", "validation_labels_used": False,
            "rows": "parseable and not marked synthetic",
            "control": "sample intact eligible leakage groups matched exactly by language/label multiset",
            "sensitivity": "maximize target-family exposure subject to the same group matching; seeded tie-breaks",
            "withholding": "remove groups containing the target family or a recorded project linked to it",
            "seed": SEED, "cluster_resamples": RESAMPLES, "minimum_groups": MIN_GROUPS,
            "minimum_groups_per_class": MIN_GROUPS_PER_CLASS, "minimum_resample_fraction": 0.95,
        },
        "reproducibility": {
            "os": platform.system(), "python": platform.python_version(),
            "dependencies": {
                name: version(name)
                for name in ("numpy", "scikit-learn", "tree-sitter",
                             *(f"tree-sitter-{lang}" for lang in shortcut_study.LANGUAGES))
            },
            "implementation_sha256": {
                Path(path).name: sha256_file(Path(path))
                for path in (__file__, baseline_study.__file__, shortcut_study.__file__, code_norm.__file__, split.__file__)
            },
        },
        "result_sha256": sha256_text(json.dumps(results, sort_keys=True, separators=(",", ":"), allow_nan=False)),
        **results,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split-dir", type=Path, default=SPLITS_DIR)
    parser.add_argument("--output", type=Path, default=REPORTS_DIR / "research/collection_shift_v2_windows.json")
    args = parser.parse_args()
    try:
        report = run_study(args.split_dir)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8", newline="\n") as out:
            out.write(json.dumps(report, indent=2, allow_nan=False) + "\n")
    except (OSError, ValueError, ConvergenceWarning) as exc:
        parser.exit(1, f"Study not published: {exc}\n")
    print(f"{args.output} results_sha256={report['result_sha256']}")


if __name__ == "__main__":
    main()
