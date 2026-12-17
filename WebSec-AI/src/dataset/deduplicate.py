"""Detect exact, structural, and near-duplicate samples.

Clusters are recorded on the records and in a CSV report. Records stay in
the validated file. A label conflict removes supervised eligibility and stores
the previous value on the record.
"""

from __future__ import annotations

import argparse
import hashlib
from collections import defaultdict
from typing import Any

import pandas as pd

from src.config import load_config
from src.dataset.code_norm import normalize_code
from src.io_utils import iter_jsonl, sha256_text, write_json, write_jsonl
from src.logging_utils import get_logger
from src.paths import DATA_DIR, REPORTS_DIR, ensure_dirs
from src.schema import SUPERVISED_STATUSES

LOGGER = get_logger("websec.deduplicate")


class UnionFind:
    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def add(self, item: str) -> None:
        self.parent.setdefault(item, item)

    def find(self, item: str) -> str:
        self.add(item)
        while self.parent[item] != item:
            self.parent[item] = self.parent[self.parent[item]]
            item = self.parent[item]
        return item

    def union(self, left: str, right: str) -> None:
        root_left, root_right = self.find(left), self.find(right)
        if root_left != root_right:
            self.parent[root_right] = root_left


def deduplicate(config: dict | None = None) -> dict[str, Any]:
    ensure_dirs()
    config = config or load_config()
    path = DATA_DIR / "validated_dataset.jsonl"
    if not path.is_file():
        raise FileNotFoundError("validated_dataset.jsonl is missing. Run python -m src.dataset.validate first.")
    records = [record for _, record, error in iter_jsonl(path) if record and not error]
    threshold = float(config["splits"]["near_duplicate_jaccard"])
    shingle_size = int(config["splits"]["shingle_size"])
    prepared = [_prepare(record) for record in records]
    exact = UnionFind()
    structural = UnionFind()
    near = UnionFind()
    by_exact: dict[str, list[int]] = defaultdict(list)
    by_structural: dict[str, list[int]] = defaultdict(list)
    for index, item in enumerate(prepared):
        sample_id = item["record"]["sample_id"]
        exact.add(sample_id)
        structural.add(sample_id)
        near.add(sample_id)
        by_exact[item["exact_hash"]].append(index)
        by_structural[item["structural_hash"]].append(index)
    for indexes in by_exact.values():
        _union_indexes(exact, prepared, indexes)
    for indexes in by_structural.values():
        _union_indexes(structural, prepared, indexes)
    _near_duplicates(prepared, near, threshold, shingle_size)
    rows = []
    for item in prepared:
        record = item["record"]
        sample_id = record["sample_id"]
        record["exact_cluster_id"] = exact.find(sample_id)
        record["structural_cluster_id"] = structural.find(sample_id)
        record["near_duplicate_cluster_id"] = near.find(sample_id)
        record["normalization_method"] = item["method"]
    conflicts = _label_conflicts_from_clusters(prepared)
    for item in prepared:
        record = item["record"]
        sample_id = record["sample_id"]
        if sample_id in conflicts:
            record["label_conflict"] = True
            record["validation"]["label_conflict_with"] = conflicts[sample_id]
            if record.get("supervision_eligible") is True:
                record["validation"]["previous_supervision_eligible"] = True
                record["supervision_eligible"] = False
        else:
            record["label_conflict"] = False
    cluster_sizes = _sizes(prepared, "near_duplicate_cluster_id")
    for item in prepared:
        record = item["record"]
        size = cluster_sizes[record["near_duplicate_cluster_id"]]
        if size > 1 or record["label_conflict"]:
            rows.append(
                {
                    "sample_id": record["sample_id"],
                    "language": record["language"],
                    "label": record["label"],
                    "source": record["provenance"]["source"],
                    "exact_cluster_id": record["exact_cluster_id"],
                    "structural_cluster_id": record["structural_cluster_id"],
                    "near_duplicate_cluster_id": record["near_duplicate_cluster_id"],
                    "near_cluster_size": size,
                    "label_conflict": record["label_conflict"],
                    "normalization_method": record["normalization_method"],
                }
            )
    final_records = [item["record"] for item in prepared]
    write_jsonl(path, final_records)
    from src.dataset.validate import _write_csv

    _write_csv(final_records)
    pd.DataFrame(rows).to_csv(REPORTS_DIR / "duplicate_report.csv", index=False)
    summary = {
        "records": len(prepared),
        "exact_duplicate_clusters": _nonsingleton(prepared, "exact_cluster_id"),
        "structural_duplicate_clusters": _nonsingleton(prepared, "structural_cluster_id"),
        "near_duplicate_clusters": _nonsingleton(prepared, "near_duplicate_cluster_id"),
        "label_conflicts": len(conflicts),
        "near_duplicate_jaccard": threshold,
        "supervised_candidates_pre_conflict_filter": sum(
            1
            for item in prepared
            if item["record"].get("label") in (0, 1)
            and (
                item["record"].get("supervision_eligible") is True
                or item["record"].get("validation", {}).get("previous_supervision_eligible") is True
            )
            and item["record"].get("validation", {}).get("status") in {"synthetic_controlled", "benchmark_label", "sard_metadata"}
        ),
        "supervised_candidates_post_conflict_filter": sum(
            1
            for item in prepared
            if item["record"].get("supervision_eligible") is True
            and item["record"].get("label") in (0, 1)
            and not item["record"].get("label_conflict")
            and item["record"].get("validation", {}).get("status") in {"synthetic_controlled", "benchmark_label", "sard_metadata"}
        ),
    }
    quality_path = REPORTS_DIR / "dataset_quality_report.json"
    quality: dict[str, Any] = {}
    if quality_path.is_file():
        import json

        quality = json.loads(quality_path.read_text(encoding="utf-8"))
    quality["duplicates"] = summary
    quality["supervised_candidates"] = summary["supervised_candidates_pre_conflict_filter"]
    quality["supervised_candidates_post_conflict_filter"] = summary["supervised_candidates_post_conflict_filter"]
    quality["label_conflicts"] = summary["label_conflicts"]
    write_json(quality_path, quality)
    _refresh_validation_markdown(quality)
    LOGGER.info(
        "Near-duplicate clusters: %s; label conflicts: %s",
        summary["near_duplicate_clusters"],
        summary["label_conflicts"],
    )
    return summary


def _prepare(record: dict[str, Any]) -> dict[str, Any]:
    normalized = normalize_code(record["source_code"], record["language"])
    tokens = normalized["tokens"]
    return {
        "record": record,
        "tokens": tokens,
        "method": normalized["method"],
        "exact_hash": sha256_text(normalized["normalized"]),
        "structural_hash": sha256_text(normalized["skeleton"]),
        "signature": _signature(tokens),
    }


def _signature(tokens: tuple[str, ...], bands: int = 8, rows: int = 4) -> tuple[int, ...]:
    if not tokens:
        return tuple(0 for _ in range(bands * rows))
    shingles = [" ".join(tokens[index : index + 5]) for index in range(max(1, len(tokens) - 4))]
    values = []
    for index in range(bands * rows):
        values.append(min(int(hashlib.sha1(f"{index}:{shingle}".encode()).hexdigest()[:8], 16) for shingle in shingles))
    return tuple(values)


def _near_duplicates(prepared: list[dict[str, Any]], clusters: UnionFind, threshold: float, shingle_size: int) -> None:
    buckets: dict[tuple, list[int]] = defaultdict(list)
    for index, item in enumerate(prepared):
        signature = item["signature"]
        for band in range(0, len(signature), 4):
            key = (item["record"]["language"], band, signature[band : band + 4])
            buckets[key].append(index)
    compared: set[tuple[int, int]] = set()
    for indexes in buckets.values():
        if len(indexes) < 2 or len(indexes) > 120:
            continue
        for left_index in range(len(indexes)):
            for right_index in range(left_index + 1, len(indexes)):
                pair = (indexes[left_index], indexes[right_index])
                if pair in compared:
                    continue
                compared.add(pair)
                left, right = prepared[pair[0]], prepared[pair[1]]
                if left["record"]["language"] != right["record"]["language"]:
                    continue
                score = _jaccard(_shingles(left["tokens"], shingle_size), _shingles(right["tokens"], shingle_size))
                if score >= threshold:
                    clusters.union(left["record"]["sample_id"], right["record"]["sample_id"])


def _shingles(tokens: tuple[str, ...], size: int) -> set[tuple[str, ...]]:
    if len(tokens) < size:
        return {tokens}
    return {tokens[index : index + size] for index in range(len(tokens) - size + 1)}


def _jaccard(left: set[tuple[str, ...]], right: set[tuple[str, ...]]) -> float:
    if not left and not right:
        return 1.0
    union = left | right
    if not union:
        return 0.0
    return len(left & right) / len(union)


def _union_indexes(clusters: UnionFind, prepared: list[dict[str, Any]], indexes: list[int]) -> None:
    if len(indexes) < 2:
        return
    first = prepared[indexes[0]]["record"]["sample_id"]
    for index in indexes[1:]:
        clusters.union(first, prepared[index]["record"]["sample_id"])


def _label_conflicts(prepared: list[dict[str, Any]], by_exact: dict[str, list[int]], by_structural: dict[str, list[int]]) -> dict[str, list[str]]:
    conflicts: dict[str, list[str]] = defaultdict(list)
    for groups in (by_exact, by_structural):
        for indexes in groups.values():
            labeled = [(prepared[index]["record"]["sample_id"], prepared[index]["record"]["label"]) for index in indexes]
            labels = {label for _, label in labeled if label in (0, 1)}
            if len(labels) < 2:
                continue
            for sample_id, _label in labeled:
                conflicts[sample_id] = [other for other, _ in labeled if other != sample_id]
    return conflicts


def _label_conflicts_from_clusters(prepared: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Withhold supervision when exact or structural clusters contain both labels.

    Near-duplicate clusters alone do not create a label conflict; they only
    force group-aware split placement.

    Intentional vulnerable/fixed pairs that share the same non-null ``pair_id``
    are not treated as conflicts with each other. They remain valuable training
    or evaluation evidence and stay together via leakage grouping.
    """
    by_id = {item["record"]["sample_id"]: item["record"] for item in prepared}
    conflicts: dict[str, list[str]] = defaultdict(list)
    for field in ("exact_cluster_id", "structural_cluster_id"):
        buckets: dict[str, list[str]] = defaultdict(list)
        for item in prepared:
            record = item["record"]
            if record.get("label") not in (0, 1):
                continue
            buckets[str(record[field])].append(record["sample_id"])
        for sample_ids in buckets.values():
            labels = {by_id[sample_id]["label"] for sample_id in sample_ids}
            if len(labels) < 2:
                continue
            for sample_id in sample_ids:
                record = by_id[sample_id]
                external = [
                    other
                    for other in sample_ids
                    if other != sample_id
                    and by_id[other]["label"] != record["label"]
                    and not _same_remediation_pair(record, by_id[other])
                ]
                if not external:
                    continue
                # Intentional vul/patch pairs and partially_verified-only clusters are kept.
                # Withhold only when a supervised-status record collides with an opposite label
                # outside its remediation pair.
                if not _supervised_status(record) and not any(_supervised_status(by_id[other]) for other in external):
                    continue
                if not _supervised_status(record):
                    continue
                conflicts[sample_id] = sorted(set(conflicts.get(sample_id, [])) | set(external))
    return conflicts


def _same_remediation_pair(left: dict[str, Any], right: dict[str, Any]) -> bool:
    left_pair = (left.get("provenance") or {}).get("pair_id")
    right_pair = (right.get("provenance") or {}).get("pair_id")
    return bool(left_pair) and left_pair == right_pair


def _supervised_status(record: dict[str, Any]) -> bool:
    status = (record.get("validation") or {}).get("status")
    if status in SUPERVISED_STATUSES:
        return True
    if (record.get("validation") or {}).get("previous_supervision_eligible") is True:
        return True
    # Legacy/unit fixtures without a validation block still participate in conflict checks.
    if not record.get("validation"):
        return True
    # Explicit non-supervised statuses (partially_verified, unverified, …) do not.
    return False


def _sizes(prepared: list[dict[str, Any]], field: str) -> dict[str, int]:
    counts: dict[str, int] = defaultdict(int)
    for item in prepared:
        counts[item["record"][field]] += 1
    return counts


def _nonsingleton(prepared: list[dict[str, Any]], field: str) -> int:
    counts = _sizes(prepared, field)
    return sum(1 for size in counts.values() if size > 1)


def _refresh_validation_markdown(quality: dict[str, Any]) -> None:
    path = REPORTS_DIR / "validation_report.md"
    if not path.is_file():
        return
    text = path.read_text(encoding="utf-8")
    pre = quality.get("supervised_candidates")
    post = quality.get("supervised_candidates_post_conflict_filter")
    conflicts = quality.get("label_conflicts")
    marker = "- Supervised candidates"
    lines = []
    replaced = False
    for line in text.splitlines():
        if line.startswith(marker):
            lines.append(
                f"- Supervised candidates before conflict withholding: {pre}; "
                f"after exact/structural conflict withholding: {post}; "
                f"label conflicts: {conflicts}"
            )
            replaced = True
        else:
            lines.append(line)
    if not replaced:
        lines.extend(
            [
                "",
                f"- Supervised candidates before conflict withholding: {pre}; "
                f"after exact/structural conflict withholding: {post}; "
                f"label conflicts: {conflicts}",
            ]
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Detect duplicate WebSec-Dataset records.")
    parser.add_argument("--config", default=None)
    args = parser.parse_args()
    config = load_config(Path(args.config) if args.config else None)
    summary = deduplicate(config)
    print(
        f"Exact clusters {summary['exact_duplicate_clusters']}; "
        f"near-duplicate clusters {summary['near_duplicate_clusters']}; "
        f"label conflicts {summary['label_conflicts']}"
    )


if __name__ == "__main__":
    from pathlib import Path

    main()
