"""Audit the two development splits and create a grouped selection/calibration partition."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path

from sklearn.model_selection import GroupShuffleSplit

from src.dataset.code_norm import normalize_code
from src.schema import validate_record


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def bound_rows(data, split):
    if split not in {"train", "validation"}:
        raise ValueError("This research runner cannot open test data.")
    manifest = json.loads((data / "split_manifest.json").read_bytes())
    raw = (data / f"{split}.jsonl").read_bytes()
    expected = manifest["files"][split]
    rows = [json.loads(line) for line in raw.split(b"\n") if line.strip()]
    if digest(raw) != expected["sha256"] or len(rows) != expected["records"]:
        raise ValueError(f"{split} does not match the frozen manifest.")
    return rows


def group(row):
    p = row["provenance"]
    return f"{p['source']}:{p.get('project_id') or '__UNKNOWN_PROJECT__'}"


def describe(rows):
    by_language = defaultdict(Counter)
    for row in rows:
        by_language[row["language"]][row["label"]] += 1
    return {
        "rows": len(rows),
        "labels": Counter(r["label"] for r in rows),
        "language_labels": by_language,
        "sources": Counter(r["provenance"]["source"] for r in rows),
        "recorded_validation_statuses": Counter(r["validation"].get("status", "missing") for r in rows),
        "synthetic": sum(bool(r.get("synthetic")) for r in rows),
        "projects": len({group(r) for r in rows}),
        "missing_source_reference": sum(not r["provenance"].get("source_reference") for r in rows),
        "schema_errors": sum(bool(validate_record(r)) for r in rows),
    }


def shingles(tokens, width=5):
    return set(zip(*(tokens[i:] for i in range(width)))) if len(tokens) >= width else set()


def near_pairs(left, right, threshold=0.88):
    """Exact Jaccard verification after a lexicographic prefix join."""
    index = defaultdict(set)
    for i, terms in enumerate(left):
        for token in sorted(terms)[:len(terms) - math.ceil(threshold * len(terms)) + 1]:
            index[token].add(i)
    pairs = []
    for j, terms in enumerate(right):
        candidates = set()
        for token in sorted(terms)[:len(terms) - math.ceil(threshold * len(terms)) + 1]:
            candidates.update(index[token])
        for i in candidates:
            smaller, larger = sorted((len(terms), len(left[i])))
            if smaller >= threshold * larger and len(terms & left[i]) >= threshold * len(terms | left[i]):
                pairs.append((i, j))
    return pairs


def partition(rows, clusters=None):
    groups = clusters if clusters is not None else [group(r) for r in rows]
    # First 30 draws are fixed, independent of model scores. Balance size and labels.
    split = GroupShuffleSplit(n_splits=30, test_size=0.35, random_state=42)
    valid = []
    labels = Counter(r["label"] for r in rows)
    for selection, calibration in split.split(rows, groups=groups):
        a = Counter(rows[i]["label"] for i in selection)
        b = labels - a
        if min(a.get(0, 0), a.get(1, 0), b.get(0, 0), b.get(1, 0)) >= 15:
            deviation = sum(abs(b[k] / labels[k] - 0.35) for k in (0, 1))
            valid.append((deviation, list(map(int, selection)), list(map(int, calibration))))
    if not valid:
        raise ValueError("No grouped validation/calibration partition has minimum class support.")
    _, selection, calibration = min(valid)
    return selection, calibration


def run(data, output):
    train, val = (bound_rows(data, name) for name in ("train", "validation"))
    norm = [[normalize_code(r["source_code"], r["language"]) for r in rows] for rows in (train, val)]
    raw = [[r["source_code"].replace("\r\n", "\n") for r in rows] for rows in (train, val)]
    keys = {
        "record_ids": [[r["sample_id"] for r in rows] for rows in (train, val)],
        "exact_source": raw,
        "normalized_source": [[x["normalized"] for x in rows] for rows in norm],
        "structural_signatures": [[x["skeleton"] for x in rows] for rows in norm],
        "project_ids": [[group(r) for r in rows] for rows in (train, val)],
        "source_references": [[(r["provenance"]["source"], r["provenance"]["source_reference"])
                               for r in rows if r["provenance"].get("source_reference")] for rows in (train, val)],
    }
    overlaps = {k: len(set(a) & set(b)) for k, (a, b) in keys.items()}
    overlap_sources = set(keys["normalized_source"][0]) & set(keys["normalized_source"][1])
    near = near_pairs(*[[shingles(x["tokens"]) for x in rows] for rows in norm])
    contaminated = {j for _, j in near}
    contaminated.update(j for j, x in enumerate(norm[1]) if x["normalized"] in overlap_sources)
    conflicted = set()
    decisions = defaultdict(set)
    for labels, rows in zip(norm, (train, val), strict=True):
        for x, row in zip(labels, rows, strict=True):
            decisions[x["normalized"]].add(row["label"])
    conflicted.update(k for k, labels in decisions.items() if len(labels) > 1)
    eligible = [r for i, r in enumerate(val) if i not in contaminated
                and norm[1][i]["normalized"] not in conflicted and not validate_record(r)]
    eligible_train = [r for r, x in zip(train, norm[0], strict=True)
                      if x["normalized"] not in conflicted and not validate_record(r)]
    # Keep shared projects and near/exact clones on the same side of the
    # selection/calibration partition, even if they have different origins.
    eligible_norm = [normalize_code(r["source_code"], r["language"]) for r in eligible]
    parent = list(range(len(eligible)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    seen = {}
    terms = [shingles(x["tokens"]) for x in eligible_norm]
    for i, (r, x) in enumerate(zip(eligible, eligible_norm, strict=True)):
        for key in (("project", group(r)), ("normalized", x["normalized"])):
            previous = seen.setdefault(key, i)
            parent[find(i)] = find(previous)
    for i, j in near_pairs(terms, terms):
        parent[find(i)] = find(j)
    selection, calibration = partition(eligible, [find(i) for i in range(len(eligible))])
    selected, calibrated = ([eligible[i] for i in part] for part in (selection, calibration))
    report = {
        "dataset_manifest_sha256": digest((data / "split_manifest.json").read_bytes()),
        "train": describe(train), "validation": describe(val), "overlapping_keys": overlaps,
        "test_source_opened": False, "near_duplicate_pairs": len(near),
        "near_duplicate_conflicting_label_pairs": sum(train[i]["label"] != val[j]["label"] for i, j in near),
        "normalized_conflicting_keys": len(conflicted), "prototype_train": describe(eligible_train),
        "selection": describe(selected), "calibration": describe(calibrated),
        "selection_calibration_project_overlap": len({group(r) for r in selected} & {group(r) for r in calibrated}),
        "training_calibration_project_overlap": len({group(r) for r in eligible_train} & {group(r) for r in calibrated}),
        "excluded_train_rows": len(train) - len(eligible_train), "excluded_validation_rows": len(val) - len(eligible),
        "prototype_ids": {
            "train": [r["sample_id"] for r in eligible_train],
            "selection": [r["sample_id"] for r in selected],
            "calibration": [r["sample_id"] for r in calibrated],
        },
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=2)
    print(output)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--data", type=Path, default=Path("data/splits"))
    cli.add_argument("--output", type=Path, required=True)
    args = cli.parse_args()
    run(args.data, args.output)
