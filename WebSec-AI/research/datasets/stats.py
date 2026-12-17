#!/usr/bin/env python3
"""Dataset statistics from actual websec_ai_v2 files."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from research.datasets.io_utils import file_sha256, load_jsonl, utc_now, write_json
from research.datasets.paths import CURATED_FILES, DATASET_VERSION, MANIFESTS, REPORTS, SPLITS, ensure_dirs


def run_stats() -> dict[str, Any]:
    ensure_dirs()
    category = Counter()
    domain = Counter()
    difficulty = Counter()
    source = Counter()
    license_c = Counter()
    annotation = Counter()
    split = Counter()
    missing_evidence = 0
    n = 0
    file_hashes = {}

    for key, path in CURATED_FILES.items():
        rows = load_jsonl(path)
        if path.is_file():
            file_hashes[key] = file_sha256(path)
        for row in rows:
            n += 1
            category[str(row.get("category"))] += 1
            domain[str(row.get("domain"))] += 1
            difficulty[str(row.get("difficulty"))] += 1
            source[str((row.get("source") or {}).get("dataset"))] += 1
            license_c[str((row.get("license") or {}).get("spdx_or_name"))] += 1
            annotation[str(row.get("annotation_status"))] += 1
            split[str(row.get("split"))] += 1
            if row.get("category") in {"evidence", "knowledge", "reasoning"} and not row.get("evidence"):
                # evidence optional for some knowledge; count empty only for evidence category
                if row.get("category") == "evidence":
                    missing_evidence += 1

    split_files = {}
    for name in ("train", "development", "sealed_test"):
        p = SPLITS / f"{name}.jsonl"
        split_files[name] = len(load_jsonl(p)) if p.is_file() else 0

    stats = {
        "generated_at_utc": utc_now(),
        "dataset_version": DATASET_VERSION,
        "total_records": n,
        "counts_per_category": dict(category),
        "counts_per_domain": dict(domain),
        "difficulty_distribution": dict(difficulty),
        "source_distribution": dict(source),
        "license_distribution": dict(license_c),
        "annotation_status": dict(annotation),
        "split_distribution_on_curated": dict(split),
        "split_file_counts": split_files,
        "missing_evidence_rate_evidence_category": round(missing_evidence / max(category.get("evidence", 1), 1), 4),
        "file_sha256": file_hashes,
    }
    write_json(REPORTS / "dataset_statistics.json", stats)
    write_json(MANIFESTS / "manifest.json", {
        "dataset_version": DATASET_VERSION,
        "generated_at_utc": stats["generated_at_utc"],
        "total_records": n,
        "files": {k: {"sha256": v, "path": str(CURATED_FILES[k])} for k, v in file_hashes.items()},
        "split_file_counts": split_files,
    })

    quality = {
        "generated_at_utc": utc_now(),
        "total_records": n,
        "pilot_targets_note": "Targets are aspirational; actual counts below are measured.",
        "actual_counts": dict(category),
        "annotation_honesty": "machine_curated and source_inherited dominate unless researcher_reviewed appears",
        "split_file_counts": split_files,
    }
    write_json(REPORTS / "dataset_quality_report.json", quality)
    md = [
        "# Dataset Quality Report",
        "",
        f"- Dataset version: `{DATASET_VERSION}`",
        f"- Total records: **{n}**",
        f"- Splits train/dev/sealed: **{split_files.get('train')}/{split_files.get('development')}/{split_files.get('sealed_test')}**",
        "",
        "## Category counts (measured)",
        "",
        "```json",
        json.dumps(dict(category), indent=2),
        "```",
        "",
        "## Annotation status (measured)",
        "",
        "```json",
        json.dumps(dict(annotation), indent=2),
        "```",
        "",
        "Machine-curated rows are **not** claimed as expert-validated.",
        "",
    ]
    (REPORTS / "dataset_quality_report.md").write_text("\n".join(md), encoding="utf-8")
    return stats


def main() -> None:
    stats = run_stats()
    print(json.dumps({"total_records": stats["total_records"], "counts_per_category": stats["counts_per_category"], "split_file_counts": stats["split_file_counts"]}, indent=2))


if __name__ == "__main__":
    main()
