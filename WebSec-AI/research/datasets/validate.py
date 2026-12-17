#!/usr/bin/env python3
"""Validate curated websec_ai_v2 JSONL against schemas + invariants."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

from research.datasets.io_utils import load_jsonl, utc_now, write_json
from research.datasets.paths import CURATED_FILES, REPORTS, ensure_dirs
from research.datasets.schema_validate import validate_record
from research.datasets.sealed import load_sealed_blocklist


def validate_files(paths: list[Path] | None = None) -> dict[str, Any]:
    ensure_dirs()
    sealed = load_sealed_blocklist()
    files = paths or list(CURATED_FILES.values())
    results = []
    id_counts: Counter[str] = Counter()
    errors_total = 0
    for path in files:
        rows = load_jsonl(path)
        file_errors = []
        for idx, row in enumerate(rows):
            rid = str(row.get("id") or "")
            id_counts[rid] += 1
            errs = validate_record(row)
            src_id = str((row.get("source") or {}).get("source_record_id") or "")
            if src_id in sealed["id_set"] and row.get("split") in {"train", "development", "unassigned"}:
                errs.append("sealed_source_id_present_in_non_test")
            if not row.get("license"):
                errs.append("missing_license")
            if not (row.get("provenance") or {}).get("method"):
                errs.append("missing_provenance_method")
            if errs:
                errors_total += 1
                file_errors.append({"line": idx + 1, "id": rid, "errors": errs})
        results.append(
            {
                "path": str(path),
                "n": len(rows),
                "n_invalid": len(file_errors),
                "errors": file_errors[:200],
            }
        )
    dup_ids = sorted([i for i, c in id_counts.items() if i and c > 1])
    report = {
        "generated_at_utc": utc_now(),
        "n_files": len(results),
        "n_invalid_rows": errors_total,
        "duplicate_ids": dup_ids[:200],
        "n_duplicate_ids": len(dup_ids),
        "files": results,
        "ok": errors_total == 0 and not dup_ids,
    }
    write_json(REPORTS / "validation_report.json", report)
    return report


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--path", action="append", default=None)
    args = parser.parse_args()
    paths = [Path(p) for p in args.path] if args.path else None
    report = validate_files(paths)
    print(json.dumps({"ok": report["ok"], "n_invalid_rows": report["n_invalid_rows"], "n_duplicate_ids": report["n_duplicate_ids"]}, indent=2))
    if not report["ok"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
