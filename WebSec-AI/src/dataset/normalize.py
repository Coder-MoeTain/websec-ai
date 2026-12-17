"""Combine raw records and apply the canonical schema."""

from __future__ import annotations

import argparse
from typing import Any

from src.constants import DATASET_NAME, DATASET_VERSION
from src.io_utils import iter_jsonl, sha256_text, write_jsonl
from src.logging_utils import get_logger
from src.paths import DATA_DIR, RAW_DIR, ensure_dirs
from src.schema import validate_record

LOGGER = get_logger("websec.normalize")


def normalize() -> dict[str, Any]:
    ensure_dirs()
    raw_records, malformed = _load_raw()
    raw_path = DATA_DIR / "raw_dataset.jsonl"
    write_jsonl(raw_path, raw_records)
    normalized: list[dict[str, Any]] = []
    excluded: list[dict[str, Any]] = []
    ordered = sorted(raw_records, key=lambda record: (
        str(record.get("provenance", {}).get("source", "")),
        str(record.get("sample_id", "")),
        str(record.get("label", "")),
    ))
    for record in ordered:
        reasons = validate_record(record)
        if reasons:
            excluded.append({"sample_id": record.get("sample_id"), "reasons": reasons, "record": record})
            continue
        normalized.append(record)
    for index, record in enumerate(normalized, start=1):
        record["provisional_id"] = record["sample_id"]
        record["sample_id"] = f"WSA-{index:06d}"
        record["dataset"] = DATASET_NAME
        record["dataset_version"] = DATASET_VERSION
        record["content_sha256"] = sha256_text(record["source_code"])
    normalized_path = DATA_DIR / "normalized_dataset.jsonl"
    excluded_path = DATA_DIR / "excluded.jsonl"
    write_jsonl(normalized_path, normalized)
    write_jsonl(excluded_path, excluded)
    summary = {
        "raw_records": len(raw_records),
        "malformed_lines": len(malformed),
        "normalized_records": len(normalized),
        "excluded_records": len(excluded),
        "raw_path": str(raw_path),
        "normalized_path": str(normalized_path),
        "excluded_path": str(excluded_path),
    }
    LOGGER.info(
        "Normalized %s records; excluded %s; malformed lines %s",
        summary["normalized_records"],
        summary["excluded_records"],
        summary["malformed_lines"],
    )
    from src.dataset.integrity import audit_and_repair

    summary["integrity"] = {
        "canonical_pass": audit_and_repair(repair=True)["canonical_pass"],
        "malformed_total": summary["malformed_lines"],
    }
    return summary


def _load_raw() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    records: list[dict[str, Any]] = []
    malformed: list[dict[str, Any]] = []
    paths = sorted(RAW_DIR.rglob("*.jsonl"))
    if not paths:
        LOGGER.warning("No raw JSONL files were found under %s", RAW_DIR)
    for path in paths:
        for line_number, record, error in iter_jsonl(path):
            if error or record is None:
                malformed.append({"path": str(path), "line": line_number, "error": error})
                continue
            records.append(record)
    quarantine = DATA_DIR / "malformed.jsonl"
    write_jsonl(quarantine, malformed)
    return records, malformed


def main() -> None:
    argparse.ArgumentParser(description="Normalize raw WebSec-Dataset records.").parse_args()
    summary = normalize()
    print(
        f"Raw {summary['raw_records']}; normalized {summary['normalized_records']}; "
        f"excluded {summary['excluded_records']}; malformed {summary['malformed_lines']}"
    )


if __name__ == "__main__":
    main()
