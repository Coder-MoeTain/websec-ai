"""Language × CWE coverage matrix from the actual validated file."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from src.constants import CWE_NAMES, LANGUAGES
from src.dataset.coverage import is_synthetic
from src.io_utils import iter_jsonl, sha256_text, write_json
from src.paths import DATA_DIR, REPORTS_DIR, SPLITS_DIR


def build_coverage(records_path: Path | None = None, split_dir: Path | None = None) -> dict[str, Any]:
    records_path = records_path or (DATA_DIR / "validated_dataset.jsonl")
    split_dir = split_dir or SPLITS_DIR
    records = [record for _, record, error in iter_jsonl(records_path) if record and not error]
    membership = {}
    for name in ("train", "validation", "test", "external_juliet", "cross_project_test"):
        path = split_dir / f"{name}.jsonl"
        if not path.is_file():
            continue
        for _, record, error in iter_jsonl(path):
            if record and not error:
                membership[record["sample_id"]] = name

    matrix: dict[str, dict[str, Any]] = {}
    projects: set[str] = set()
    functions: set[str] = set()
    for language in LANGUAGES:
        matrix[language] = {}
        for cwe_id in CWE_NAMES:
            rows = [record for record in records if record["language"] == language and record["cwe_id"] == cwe_id]
            supervised = [
                record
                for record in rows
                if record.get("supervision_eligible") and record.get("label") in (0, 1) and not record.get("label_conflict")
            ]
            independent = [record for record in supervised if not is_synthetic(record)]
            splits = Counter(membership.get(record["sample_id"], "unassigned") for record in supervised)
            matrix[language][cwe_id] = {
                "records": len(rows),
                "supervised": len(supervised),
                "independent": len(independent),
                "synthetic": sum(1 for record in supervised if is_synthetic(record)),
                "vulnerable": sum(1 for record in supervised if record["label"] == 1),
                "secure": sum(1 for record in supervised if record["label"] == 0),
                "train": splits.get("train", 0),
                "validation": splits.get("validation", 0),
                "test": splits.get("test", 0),
                "external_juliet": splits.get("external_juliet", 0),
                "status": _cell_status(independent, splits),
            }
    for record in records:
        projects.add(str((record.get("provenance") or {}).get("project_id") or record["sample_id"]))
        functions.add(sha256_text(record["source_code"] + "|" + record["language"]))

    verified = sum(1 for record in records if (record.get("validation") or {}).get("status") in {"benchmark_label", "sard_metadata", "synthetic_controlled"})
    payload = {
        "records": len(records),
        "unique_projects": len(projects),
        "unique_function_hashes": len(functions),
        "verified_or_controlled_labels": verified,
        "public_benchmark_or_sard": sum(1 for record in records if (record.get("provenance") or {}).get("source") in {"owasp-benchmark", "nist-sard", "nist-sard-juliet"}),
        "synthetic": sum(1 for record in records if is_synthetic(record)),
        "matrix": matrix,
        "aspirational_target": 12000,
        "shortfall": max(0, 12000 - len(records)),
        "note": "Cells marked insufficient lack independent supervised test rows. No fabricated samples were added to fill them.",
    }
    destination = REPORTS_DIR / "dataset" / "cwe_language_coverage_matrix.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    write_json(destination, payload)
    return payload


def _cell_status(independent: list[dict[str, Any]], splits: Counter) -> str:
    if len(independent) == 0:
        return "insufficient_independent"
    if splits.get("test", 0) == 0 and splits.get("external_juliet", 0) == 0:
        return "no_independent_test"
    if splits.get("train", 0) == 0:
        return "no_train"
    if splits.get("test", 0) < 5 and splits.get("external_juliet", 0) == 0:
        return "thin_test"
    return "present"


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the language × CWE coverage matrix.")
    args = parser.parse_args()
    _ = args
    payload = build_coverage()
    print(f"records={payload['records']} projects={payload['unique_projects']} shortfall={payload['shortfall']}")


if __name__ == "__main__":
    main()
