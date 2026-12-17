"""Research splits that do not trade leakage for a target percentage.

Protocol A separates OWASP test cases and keeps near-duplicate groups intact.
Protocol B holds out whole independent SARD projects.
Protocol C writes a language slice and says when that slice cannot be scored.
Protocol D keeps Juliet as an external suite and out of the in-domain files.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from src.config import load_config
from src.constants import CWE_NAMES, DATASET_VERSION, LANGUAGES
from src.dataset.coverage import is_independent_project, is_juliet, is_synthetic, slice_assessment
from src.dataset.deduplicate import UnionFind
from src.io_utils import iter_jsonl, sha256_file, write_json, write_jsonl
from src.logging_utils import get_logger
from src.paths import DATA_DIR, REPORTS_DIR, SPLITS_DIR, ensure_dirs
from src.schema import supervision_allowed

LOGGER = get_logger("websec.split")

SPLIT_NAMES = ("train", "validation", "test")
PROTOCOL_A = "in_domain"


def split_dataset(config: dict | None = None) -> dict[str, Any]:
    ensure_dirs()
    config = config or load_config()
    path = DATA_DIR / "validated_dataset.jsonl"
    if not path.is_file():
        raise FileNotFoundError("validated_dataset.jsonl is missing. Run validate and deduplicate first.")
    records = [record for _, record, error in iter_jsonl(path) if record and not error]
    supervised = [record for record in records if supervision_allowed(record)]
    held = [record for record in records if not supervision_allowed(record)]
    split_config = config["splits"]
    seed = int(split_config["seed"])
    ratios = {name: float(split_config[name]) for name in SPLIT_NAMES}
    min_records = int(split_config.get("min_score_records", 20))

    groups, membership = leakage_groups(supervised)
    external_ids, fused = _external_groups(groups)
    in_domain_groups = {key: rows for key, rows in groups.items() if key not in external_ids}
    holdout, holdout_notes = reserve_independent_projects(
        in_domain_groups,
        seed,
        float(split_config.get("cross_project_holdout", 0.15)),
        min_records,
    )
    assignment, exceptions = assign_stratified(in_domain_groups, ratios, seed, holdout)
    split_of_group = {group_id: name for name, group_ids in assignment.items() for group_id in group_ids}

    partitions = {name: [] for name in SPLIT_NAMES}
    for record in supervised:
        group_id = membership[record["sample_id"]]
        if group_id in external_ids:
            continue
        partitions[split_of_group[group_id]].append(record)
    external = [record for record in supervised if membership[record["sample_id"]] in external_ids]
    for name, rows in partitions.items():
        write_jsonl(SPLITS_DIR / f"{name}.jsonl", rows)
    write_jsonl(SPLITS_DIR / "external_juliet.jsonl", external)
    write_jsonl(SPLITS_DIR / "held.jsonl", held)

    real_world = [
        record
        for record in records
        if record.get("provenance", {}).get("real_world")
        and record.get("label") in (0, 1)
        and (record.get("provenance", {}).get("cve_id") or record.get("provenance", {}).get("source") == "zenodo-mlvd")
    ]
    write_jsonl(SPLITS_DIR / "real_world_cve.jsonl", real_world)
    partially = [
        record
        for record in records
        if (record.get("validation") or {}).get("status") == "partially_verified"
    ]
    write_jsonl(SPLITS_DIR / "partially_verified.jsonl", partially)

    cross_project_test = [record for record in partitions["test"] if is_independent_project(record)]
    write_jsonl(SPLITS_DIR / "cross_project_train.jsonl", partitions["train"])
    write_jsonl(SPLITS_DIR / "cross_project_validation.jsonl", partitions["validation"])
    write_jsonl(SPLITS_DIR / "cross_project_test.jsonl", cross_project_test)
    language_dir = SPLITS_DIR / "cross_language"
    language_dir.mkdir(parents=True, exist_ok=True)
    language_sets = {}
    for language in LANGUAGES:
        rows = [record for record in partitions["test"] if record["language"] == language]
        write_jsonl(language_dir / f"{language}.jsonl", rows)
        language_sets[language] = rows

    exception_path = SPLITS_DIR / "placement_exceptions.jsonl"
    write_jsonl(exception_path, exceptions)
    manifest = _manifest(
        partitions,
        external,
        held,
        seed,
        ratios,
        groups,
        in_domain_groups,
        assignment,
        exceptions,
        exception_path,
        fused,
        holdout,
        holdout_notes,
        cross_project_test,
        language_sets,
        min_records,
        membership,
        supervised,
        real_world=real_world,
        partially_verified=partially,
    )
    write_json(SPLITS_DIR / "split_manifest.json", manifest)
    _update_statistics(manifest)
    LOGGER.info(
        "In-domain train=%s validation=%s test=%s external_juliet=%s held=%s real_world_cve=%s",
        len(partitions["train"]),
        len(partitions["validation"]),
        len(partitions["test"]),
        len(external),
        len(held),
        len(real_world),
    )
    return manifest


def leakage_groups(records: list[dict[str, Any]]) -> tuple[dict[str, list[dict[str, Any]]], dict[str, str]]:
    """Union related samples with exact, structural, and near-duplicate clusters."""
    clusters = UnionFind()
    for record in records:
        clusters.add(record["sample_id"])
    _union_key(records, clusters, _related_key)
    for field in ("exact_cluster_id", "structural_cluster_id", "near_duplicate_cluster_id"):
        _union_shared_cluster(records, clusters, field)
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    membership: dict[str, str] = {}
    for record in records:
        root = clusters.find(record["sample_id"])
        grouped[root].append(record)
        membership[record["sample_id"]] = root
    return grouped, membership


def _related_key(record: dict[str, Any]) -> str:
    provenance = record.get("provenance") or {}
    return str(provenance.get("family_id") or provenance.get("pair_id") or provenance.get("project_id") or record["sample_id"])


def _union_key(records: list[dict[str, Any]], clusters: UnionFind, key_fn) -> None:
    buckets: dict[str, list[str]] = defaultdict(list)
    for record in records:
        buckets[key_fn(record)].append(record["sample_id"])
    for sample_ids in buckets.values():
        if len(sample_ids) < 2:
            continue
        first = sample_ids[0]
        for sample_id in sample_ids[1:]:
            clusters.union(first, sample_id)


def _union_shared_cluster(records: list[dict[str, Any]], clusters: UnionFind, field: str) -> None:
    buckets: dict[str, list[str]] = defaultdict(list)
    for record in records:
        value = record.get(field)
        if value:
            buckets[str(value)].append(record["sample_id"])
    for sample_ids in buckets.values():
        if len(sample_ids) < 2:
            continue
        first = sample_ids[0]
        for sample_id in sample_ids[1:]:
            clusters.union(first, sample_id)


def _external_groups(groups: dict[str, list[dict[str, Any]]]) -> tuple[set[str], list[dict[str, Any]]]:
    external: set[str] = set()
    fused: list[dict[str, Any]] = []
    for key, rows in groups.items():
        if not any(is_juliet(record) for record in rows):
            continue
        external.add(key)
        others = sorted({record["provenance"]["source"] for record in rows if not is_juliet(record)})
        if others:
            fused.append(
                {
                    "group_id": key,
                    "records": len(rows),
                    "other_sources": others,
                    "reason": "A leakage group contains Juliet and another source. The whole group stays in the external suite.",
                }
            )
    return external, fused


def reserve_independent_projects(
    groups: dict[str, list[dict[str, Any]]],
    seed: int,
    holdout_ratio: float,
    min_records: int = 20,
) -> tuple[set[str], list[dict[str, Any]]]:
    """Hold out whole SARD projects. Other suites are not split to imitate that."""
    by_language: dict[str, list[str]] = defaultdict(list)
    for key, rows in groups.items():
        if rows and all(is_independent_project(record) for record in rows):
            by_language[_group_language(rows)].append(key)
    reserved: set[str] = set()
    notes: list[dict[str, Any]] = []
    for language in LANGUAGES:
        keys = by_language.get(language, [])
        if len(keys) < 2:
            notes.append(
                {
                    "language": language,
                    "independent_projects": len(keys),
                    "reserved_projects": 0,
                    "reason": (
                        "Fewer than two independent projects are available, so a project cannot be held out "
                        "and still leave another project for training. No record was moved to fill the test split."
                    ),
                }
            )
            continue
        total = sum(len(groups[key]) for key in keys)
        ratio_target = max(1, int(round(holdout_ratio * total)))
        # A hold-out smaller than the scoring minimum cannot support a cross-project score.
        # Keep at least half the projects available for training.
        target = max(ratio_target, min(min_records, total // 2))
        chosen: list[str] = []
        count = 0
        labels: set[int] = set()
        for key in sorted(keys, key=lambda item: (len(groups[item]), _tie(seed, item))):
            if count >= target and labels >= {0, 1}:
                break
            size = len(groups[key])
            group_labels = {int(record["label"]) for record in groups[key] if record.get("label") in (0, 1)}
            chosen.append(key)
            count += size
            labels |= group_labels
        reserved.update(chosen)
        notes.append(
            {
                "language": language,
                "independent_projects": len(keys),
                "reserved_projects": len(chosen),
                "reserved_records": count,
                "ratio_target_records": ratio_target,
                "target_records": target,
                "labels": sorted(labels),
                "reason": "Complete independent SARD projects were reserved for cross-project evaluation before the in-domain ratio was applied.",
            }
        )
    return reserved, notes


def assign_stratified(
    groups: dict[str, list[dict[str, Any]]],
    ratios: dict[str, float],
    seed: int,
    reserved_test: set[str] | None = None,
) -> tuple[dict[str, list[str]], list[dict[str, Any]]]:
    reserved_test = reserved_test or set()
    by_stratum: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(dict)
    for key, rows in groups.items():
        by_stratum[_stratum_name(rows)][key] = rows
    assigned = {name: [] for name in SPLIT_NAMES}
    notes: list[dict[str, Any]] = []
    for language in sorted(by_stratum):
        part, stratum_notes = assign_groups(by_stratum[language], ratios, seed, stratum=language, reserved_test=reserved_test)
        for name, keys in part.items():
            assigned[name].extend(keys)
        notes.extend(stratum_notes)
    coverage_notes = ensure_train_coverage(groups, assigned, reserved_test, seed)
    notes.extend(coverage_notes)
    return assigned, notes


def ensure_train_coverage(
    groups: dict[str, list[dict[str, Any]]],
    assigned: dict[str, list[str]],
    reserved_test: set[str],
    seed: int,
) -> list[dict[str, Any]]:
    """Move intact groups into train when a language or CWE would otherwise miss training.

    Reserved cross-project test groups stay in test. Groups are never split.
    """
    notes: list[dict[str, Any]] = []
    split_of = {group_id: name for name, keys in assigned.items() for group_id in keys}

    def relocate(group_id: str, reason: str) -> None:
        current = split_of[group_id]
        if current == "train" or group_id in reserved_test:
            return
        assigned[current].remove(group_id)
        assigned["train"].append(group_id)
        split_of[group_id] = "train"
        notes.append(
            {
                "stratum": _stratum_name(groups[group_id]),
                "group_id": group_id,
                "size": len(groups[group_id]),
                "assigned_to": "train",
                "previous_split": current,
                "reason": reason,
            }
        )

    for language in LANGUAGES:
        language_groups = [key for key, rows in groups.items() if _group_language(rows) == language and key not in reserved_test]
        if not language_groups:
            continue
        if any(split_of.get(key) == "train" for key in language_groups):
            continue
        choice = sorted(language_groups, key=lambda key: (len(groups[key]), _tie(seed, key)))[0]
        relocate(choice, f"Language {language} had no training group. One intact group was moved into train.")

    for cwe_id in CWE_NAMES:
        cwe_groups = [
            key
            for key, rows in groups.items()
            if key not in reserved_test and any(record.get("cwe_id") == cwe_id for record in rows)
        ]
        if not cwe_groups:
            continue
        if any(split_of.get(key) == "train" for key in cwe_groups):
            continue
        choice = sorted(cwe_groups, key=lambda key: (len(groups[key]), _tie(seed, key)))[0]
        relocate(choice, f"{cwe_id} had no training group. One intact group was moved into train.")

    # Prefer non-synthetic language×CWE train coverage when an intact group exists.
    for language in LANGUAGES:
        for cwe_id in CWE_NAMES:
            candidates = [
                key
                for key, rows in groups.items()
                if key not in reserved_test
                and _group_language(rows) == language
                and any(record.get("cwe_id") == cwe_id and not is_synthetic(record) for record in rows)
            ]
            if not candidates:
                continue
            if any(split_of.get(key) == "train" for key in candidates):
                continue
            choice = sorted(candidates, key=lambda key: (len(groups[key]), _tie(seed, key)))[0]
            relocate(
                choice,
                f"{language}/{cwe_id} had non-synthetic groups but none in train. One intact group was moved into train.",
            )
    return notes


def assign_groups(
    groups: dict[str, list[dict[str, Any]]],
    ratios: dict[str, float],
    seed: int,
    stratum: str = "all",
    reserved_test: set[str] | None = None,
) -> tuple[dict[str, list[str]], list[dict[str, Any]]]:
    """Assign intact groups. Ties prefer train, then validation, then test."""
    reserved_test = reserved_test or set()
    total = sum(len(rows) for rows in groups.values()) or 1
    targets = {name: float(ratios[name]) * total for name in SPLIT_NAMES}
    counts = {name: 0 for name in SPLIT_NAMES}
    assigned = {name: [] for name in SPLIT_NAMES}
    notes: list[dict[str, Any]] = []
    for key in list(groups):
        if key not in reserved_test:
            continue
        size = len(groups[key])
        assigned["test"].append(key)
        counts["test"] += size
        notes.append(
            {
                "stratum": stratum,
                "group_id": key,
                "size": size,
                "assigned_to": "test",
                "reason": "Reserved as a complete independent project. Members were not divided across splits.",
            }
        )
    order = sorted((key for key in groups if key not in reserved_test), key=lambda key: (-len(groups[key]), _tie(seed, key)))
    for key in order:
        size = len(groups[key])
        choice = min(
            SPLIT_NAMES,
            key=lambda name: (counts[name] / targets[name] if targets[name] else float(counts[name]), SPLIT_NAMES.index(name)),
        )
        if size > targets[choice] + 1e-6:
            notes.append(
                {
                    "stratum": stratum,
                    "group_id": key,
                    "size": size,
                    "assigned_to": choice,
                    "target": targets[choice],
                    "reason": "The group is larger than this split's target. It stays intact and no member was moved to force the percentage.",
                }
            )
        assigned[choice].append(key)
        counts[choice] += size
    for name in SPLIT_NAMES:
        if counts[name] == 0:
            notes.append(
                {
                    "stratum": stratum,
                    "group_id": None,
                    "size": 0,
                    "assigned_to": name,
                    "reason": "No intact group was placed here. The split was left empty instead of moving records from another group.",
                }
            )
    return assigned, notes


def _assign(groups: dict[str, list[dict[str, Any]]], split_config: dict[str, Any], seed: int) -> dict[str, list[str]]:
    ratios = {name: float(split_config[name]) for name in SPLIT_NAMES}
    assigned, _notes = assign_groups(groups, ratios, seed, stratum="fixture")
    return assigned


def _group_language(rows: list[dict[str, Any]]) -> str:
    return Counter(row["language"] for row in rows).most_common(1)[0][0]


def _stratum_name(rows: list[dict[str, Any]]) -> str:
    cwe_id = Counter(row["cwe_id"] for row in rows).most_common(1)[0][0]
    return f"{_group_language(rows)}:{cwe_id}"


def _tie(seed: int, key: str) -> str:
    return hashlib.sha256(f"{seed}:{key}".encode()).hexdigest()


def _manifest(
    partitions: dict[str, list[dict[str, Any]]],
    external: list[dict[str, Any]],
    held: list[dict[str, Any]],
    seed: int,
    ratios: dict[str, float],
    groups: dict[str, list[dict[str, Any]]],
    in_domain_groups: dict[str, list[dict[str, Any]]],
    assignment: dict[str, list[str]],
    exceptions: list[dict[str, Any]],
    exception_path: Path,
    fused: list[dict[str, Any]],
    holdout: set[str],
    holdout_notes: list[dict[str, Any]],
    cross_project_test: list[dict[str, Any]],
    language_sets: dict[str, list[dict[str, Any]]],
    min_records: int,
    membership: dict[str, str],
    supervised: list[dict[str, Any]],
    real_world: list[dict[str, Any]] | None = None,
    partially_verified: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    real_world = real_world or []
    partially_verified = partially_verified or []
    files = {}
    for name in partitions:
        path = SPLITS_DIR / f"{name}.jsonl"
        files[name] = {"path": str(path.relative_to(DATA_DIR.parent)).replace("\\", "/"), "sha256": sha256_file(path), "records": len(partitions[name])}
    files["external_juliet"] = {
        "path": "data/splits/external_juliet.jsonl",
        "sha256": sha256_file(SPLITS_DIR / "external_juliet.jsonl"),
        "records": len(external),
    }
    files["held"] = {
        "path": "data/splits/held.jsonl",
        "sha256": sha256_file(SPLITS_DIR / "held.jsonl"),
        "records": len(held),
    }
    files["real_world_cve"] = {
        "path": "data/splits/real_world_cve.jsonl",
        "sha256": sha256_file(SPLITS_DIR / "real_world_cve.jsonl"),
        "records": len(real_world),
    }
    files["partially_verified"] = {
        "path": "data/splits/partially_verified.jsonl",
        "sha256": sha256_file(SPLITS_DIR / "partially_verified.jsonl"),
        "records": len(partially_verified),
    }
    project_notes = _project_separation_notes(supervised, membership, assignment)
    language_eval = {
        language: slice_assessment(rows, min_records=min_records, require_independent=True)
        for language, rows in language_sets.items()
    }
    cross_project_by_language = {
        language: slice_assessment(
            [record for record in cross_project_test if record["language"] == language],
            min_records=min_records,
            require_independent=True,
        )
        for language in LANGUAGES
    }
    return {
        "dataset_version": DATASET_VERSION,
        "split_protocol_version": 2,
        "random_seed": seed,
        "grouping_method": "leakage_group_stratified_by_language_and_cwe",
        "grouping_note": (
            "In-domain groups keep a family, pair, project case, and any exact, structural, or near-duplicate "
            "cluster together. OWASP test cases are separate groups. Juliet is not part of this split. "
            "Records are not moved between groups to hit the target percentages. "
            "Test records must not be used for training, feature selection, or hyperparameter tuning."
        ),
        "group_count": len(in_domain_groups),
        "largest_group": max((len(rows) for rows in in_domain_groups.values()), default=0),
        "sample_counts": {name: len(rows) for name, rows in partitions.items()},
        "held_out_of_splits": len(held),
        "class_distributions": {name: _count(rows, "label") for name, rows in partitions.items()},
        "language_distributions": {name: _count(rows, "language", LANGUAGES) for name, rows in partitions.items()},
        "cwe_distributions": {name: _count(rows, "cwe_id", CWE_NAMES) for name, rows in partitions.items()},
        "source_distributions": {
            name: dict(Counter(row["provenance"]["source"] for row in rows)) for name, rows in partitions.items()
        },
        "files": files,
        "target_ratios": ratios,
        "realized_ratios": _realized(partitions),
        "placement_exception_count": len(exceptions),
        "placement_exceptions_path": str(exception_path),
        "protocols": {
            "in_domain": {
                "description": "Group-aware split of non-Juliet supervised records, stratified by language.",
                "counts": {name: len(rows) for name, rows in partitions.items()},
                "languages_in_train": sorted({row["language"] for row in partitions["train"]}),
                "cwes_absent_from_test": [cwe for cwe in CWE_NAMES if not any(row["cwe_id"] == cwe for row in partitions["test"])],
            },
            "cross_project": {
                "description": (
                    "Independent NIST SARD projects reserved as whole projects. "
                    "OWASP Benchmark is one suite and cannot be separated at project level. "
                    "Synthetic pairs are authored scenarios, not independent projects."
                ),
                "holdout_notes": holdout_notes,
                "held_out_projects": len(holdout),
                "test_records": len(cross_project_test),
                "test_file": str(SPLITS_DIR / "cross_project_test.jsonl"),
                "by_language": cross_project_by_language,
                "project_separation": project_notes,
            },
            "cross_language": {
                "description": "Language-specific slices of the in-domain test split. Insufficient slices are not scored.",
                "by_language": language_eval,
                "files": {language: str(SPLITS_DIR / "cross_language" / f"{language}.jsonl") for language in LANGUAGES},
            },
            "external_juliet": {
                "description": "Juliet Java 1.3 is an external suite. Its score must not be merged with the in-domain test.",
                "records": len(external),
                "file": "data/splits/external_juliet.jsonl",
                "fused_with_other_sources": fused,
            },
            "real_world_cve": {
                "description": (
                    "CVE-linked or Zenodo MLVD vulnerable/patch pairs retained for real-world evaluation. "
                    "These records are not mixed into the in-domain test set and are not main-train supervised "
                    "unless independently verified."
                ),
                "records": len(real_world),
                "file": "data/splits/real_world_cve.jsonl",
                "by_language": dict(Counter(row["language"] for row in real_world)),
                "by_cwe": dict(Counter(row["cwe_id"] for row in real_world)),
            },
            "partially_verified": {
                "description": "Records with partially_verified status retained for future manual review.",
                "records": len(partially_verified),
                "file": "data/splits/partially_verified.jsonl",
            },
        },
    }


def _project_separation_notes(
    supervised: list[dict[str, Any]],
    membership: dict[str, str],
    assignment: dict[str, list[str]],
) -> list[dict[str, Any]]:
    split_of = {group_id: name for name, keys in assignment.items() for group_id in keys}
    projects: dict[str, set[str]] = defaultdict(set)
    kinds: dict[str, str] = {}
    for record in supervised:
        if is_juliet(record):
            continue
        project_id = str(record["provenance"].get("project_id") or record["sample_id"])
        projects[project_id].add(split_of.get(membership[record["sample_id"]], "external"))
        source = record["provenance"]["source"]
        if source == "owasp-benchmark":
            kinds[project_id] = "single_benchmark_suite"
        elif source == "synthetic":
            kinds[project_id] = "authored_pair"
        elif source == "nist-sard":
            kinds[project_id] = "independent_sard_case"
        else:
            kinds[project_id] = source
    notes = []
    for project_id, places in sorted(projects.items()):
        kind = kinds[project_id]
        if kind == "single_benchmark_suite":
            reason = "OWASP Benchmark is a single project. Test cases are separated only in the in-domain protocol. Project-level separation inside the suite is impossible."
        elif kind == "authored_pair":
            reason = "This project id is an authored synthetic pair, not an independent software project."
        elif len(places) > 1:
            reason = "Leakage grouping placed this project in more than one split. Those records stay together and the project is not claimed as a clean hold-out."
        else:
            reason = "The project is intact in one split."
        notes.append({"project_id": project_id, "kind": kind, "splits": sorted(places), "reason": reason})
    return notes


def _realized(partitions: dict[str, list[dict[str, Any]]]) -> dict[str, float]:
    total = sum(len(rows) for rows in partitions.values()) or 1
    return {name: len(rows) / total for name, rows in partitions.items()}


def _count(rows: list[dict[str, Any]], field: str, keys: Any = None) -> dict[str, int]:
    if field == "label":
        counts = Counter(row["label"] for row in rows)
        return {"0": counts.get(0, 0), "1": counts.get(1, 0)}
    counts = Counter(row[field] for row in rows)
    if keys is None:
        return dict(counts)
    return {str(key): counts.get(key, 0) for key in keys}


def _update_statistics(manifest: dict[str, Any]) -> None:
    statistics_path = REPORTS_DIR / "dataset_statistics.csv"
    rows: list[dict[str, str]] = []
    if statistics_path.is_file():
        with statistics_path.open(encoding="utf-8", newline="") as handle:
            for row in csv.DictReader(handle):
                if not str(row.get("dimension", "")).startswith("protocol_"):
                    rows.append(row)
    for name, counts in manifest["language_distributions"].items():
        for language, count in counts.items():
            rows.append({"dimension": f"protocol_in_domain_{name}_language", "key": language, "count": str(count)})
    for name, counts in manifest["cwe_distributions"].items():
        for cwe_id, count in counts.items():
            rows.append({"dimension": f"protocol_in_domain_{name}_cwe", "key": cwe_id, "count": str(count)})
    rows.append({"dimension": "protocol_external_juliet", "key": "records", "count": str(manifest["protocols"]["external_juliet"]["records"])})
    rows.append(
        {
            "dimension": "protocol_cross_project",
            "key": "test_records",
            "count": str(manifest["protocols"]["cross_project"]["test_records"]),
        }
    )
    statistics_path.parent.mkdir(parents=True, exist_ok=True)
    with statistics_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["dimension", "key", "count"])
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Create reproducible WebSec-Dataset splits.")
    parser.add_argument("--config", default=None)
    args = parser.parse_args()
    if args.config and Path(args.config).name == "experiments.yaml":
        from src.dataset.migrate import migrate
        from src.dataset.splitting.tracks import export_tracks

        if not (DATA_DIR / "v2" / "records.jsonl").is_file():
            migrate()
        manifest = export_tracks(Path(args.config))
        print(json.dumps(manifest["track_a_in_domain"], indent=2))
        return
    config = load_config(Path(args.config) if args.config else None)
    manifest = split_dataset(config)
    print(json.dumps(manifest["sample_counts"], indent=2))


if __name__ == "__main__":
    main()
