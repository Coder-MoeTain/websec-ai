"""Copy the working v1 dataset into the v2 schema.

The source file is read and ``data/v2/records.jsonl`` is written. ``data/v1/``
and the working v1 JSONL are not modified. No sample is created by this step.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from pathlib import Path
from typing import Any

from src.constants import CWE_NAMES
from src.dataset.schema_v2 import DATASET_VERSION, validate_v2
from src.io_utils import iter_jsonl, write_json, write_jsonl
from src.paths import DATA_DIR, SPLITS_DIR

V2_DIR = DATA_DIR / "v2"
SOURCE_TO_PROVENANCE = {
    "owasp-benchmark": "public_benchmark",
    "nist-sard-juliet": "public_benchmark",
    "nist-sard": "public_benchmark",
    "semgrep-rules": "public_repository",
    "synthetic": "synthetic",
}


def migrate(
    source_path: Path | None = None,
    destination: Path | None = None,
    split_dir: Path | None = None,
) -> dict[str, Any]:
    source_path = source_path or (DATA_DIR / "validated_dataset.jsonl")
    destination = destination or (V2_DIR / "records.jsonl")
    split_dir = split_dir or SPLITS_DIR
    records = [record for _, record, error in iter_jsonl(source_path) if record and not error]
    membership = _split_membership(split_dir)
    related = _related_ids(records)
    converted = [
        _convert(record, index, membership.get(record["sample_id"]), related)
        for index, record in enumerate(records, start=1)
    ]
    v2_id = {record["original_sample_id"]: record["sample_id"] for record in converted}
    for record in converted:
        record["related_sample_ids"] = [v2_id[sample_id] for sample_id in record["related_sample_ids"] if sample_id in v2_id]
    errors = [(record["sample_id"], validate_v2(record)) for record in converted]
    failures = [(sample_id, reasons) for sample_id, reasons in errors if reasons]
    if failures:
        raise ValueError(f"v2 migration produced {len(failures)} invalid records; first: {failures[0]}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    write_jsonl(destination, converted)
    summary = {
        "dataset_version": DATASET_VERSION,
        "source": str(source_path),
        "destination": str(destination),
        "records": len(converted),
        "source_untouched": True,
        "invented_records": 0,
    }
    write_json(destination.with_suffix(".summary.json"), summary)
    return summary


def _convert(record: dict[str, Any], index: int, split_name: str | None, related: dict[str, list[str]]) -> dict[str, Any]:
    provenance = record.get("provenance") or {}
    validation = record.get("validation") or {}
    source = str(provenance.get("source") or "")
    cwe_id = record.get("cwe_id")
    cwe_labels = [cwe_id] if cwe_id in CWE_NAMES else []
    pair_id = provenance.get("pair_id")
    original_id = record["sample_id"]
    return {
        "sample_id": f"WSA2-{index:06d}",
        "language": record["language"],
        "source_code": record["source_code"],
        "vulnerability_label": record.get("label"),
        "cwe_labels": cwe_labels,
        "vulnerability_type": CWE_NAMES.get(cwe_id, "unknown"),
        "code_location": record.get("code_location"),
        "source_location": provenance.get("source_reference"),
        "source_project": provenance.get("project_id"),
        "source_repository": provenance.get("repository") or source,
        "source_revision": provenance.get("commit"),
        "original_sample_id": original_id,
        "provenance_type": SOURCE_TO_PROVENANCE.get(source, "public_repository"),
        "license": provenance.get("license"),
        "annotation_method": validation.get("method"),
        "annotation_confidence": None,
        "verification_status": _verification(record),
        "explanation": record.get("explanation") or "",
        "remediation": record.get("remediation") or "",
        "related_sample_ids": [sample_id for sample_id in related.get(str(pair_id), []) if sample_id != original_id],
        "split_group_id": provenance.get("family_id") or provenance.get("project_id") or original_id,
        "dataset_version": DATASET_VERSION,
        "supervision_eligible": bool(record.get("supervision_eligible")) and not record.get("label_conflict"),
        "split": split_name,
        "synthetic": bool(record.get("synthetic")),
        "legacy": {
            "cwe_id": cwe_id,
            "label": record.get("label"),
            "provenance": provenance,
            "validation": validation,
            "label_conflict": bool(record.get("label_conflict")),
            "exact_cluster_id": record.get("exact_cluster_id"),
            "structural_cluster_id": record.get("structural_cluster_id"),
            "near_duplicate_cluster_id": record.get("near_duplicate_cluster_id"),
        },
    }


def _verification(record: dict[str, Any]) -> str:
    if record.get("label_conflict"):
        return "conflicting"
    status = str((record.get("validation") or {}).get("status") or "")
    if status in {"synthetic_controlled", "benchmark_label", "sard_metadata"}:
        if record.get("cwe_id") in {"CWE-287", "CWE-862"}:
            return "partially_verified"
        return "verified"
    if status in {"unverified", "unverified_semgrep"}:
        return "unverified"
    if status.startswith("excluded") or status == "unsupported_cwe":
        return "rejected"
    return "unverified"


def _related_ids(records: list[dict[str, Any]]) -> dict[str, list[str]]:
    grouped: dict[str, list[str]] = defaultdict(list)
    for record in records:
        pair_id = (record.get("provenance") or {}).get("pair_id")
        if pair_id:
            grouped[str(pair_id)].append(record["sample_id"])
    return grouped


def _split_membership(split_dir: Path) -> dict[str, str]:
    membership: dict[str, str] = {}
    for name in ("train", "validation", "test", "external_juliet", "cross_project_test"):
        path = split_dir / f"{name}.jsonl"
        if not path.is_file():
            continue
        for _, record, error in iter_jsonl(path):
            if record and not error:
                membership.setdefault(record["sample_id"], name)
    return membership


def main() -> None:
    parser = argparse.ArgumentParser(description="Migrate the working dataset to WebSec-Dataset v2 without editing v1.")
    parser.add_argument("--source", default=None)
    args = parser.parse_args()
    summary = migrate(Path(args.source) if args.source else None)
    print(f"migrated {summary['records']} records to {summary['destination']}")


if __name__ == "__main__":
    main()
