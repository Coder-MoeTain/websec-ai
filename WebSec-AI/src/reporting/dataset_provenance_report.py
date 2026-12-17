"""Correct provenance terminology for dataset quality reporting.

Partially verified CVE-related rows must never be described as confirmed
real-world ground truth suitable for supervised training.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

from src.io_utils import iter_jsonl, write_json
from src.paths import DATA_DIR, REPORTS_DIR


def _load(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [r for _, r, e in iter_jsonl(path) if r and not e]


def build_dataset_provenance_report() -> dict[str, Any]:
    validated = _load(DATA_DIR / "validated_dataset.jsonl")
    held = _load(DATA_DIR / "splits" / "held.jsonl")
    real_world_cve = _load(DATA_DIR / "splits" / "real_world_cve.jsonl")
    train = _load(DATA_DIR / "splits" / "train.jsonl")
    validation = _load(DATA_DIR / "splits" / "validation.jsonl")
    test = _load(DATA_DIR / "splits" / "test.jsonl")

    status_counts = Counter((r.get("validation") or {}).get("status") for r in validated)
    real_world_flag = [r for r in validated if (r.get("provenance") or {}).get("real_world")]
    partially = [r for r in validated if (r.get("validation") or {}).get("status") == "partially_verified"]
    benchmark = [r for r in validated if (r.get("validation") or {}).get("status") == "benchmark_label"]
    sard = [r for r in validated if (r.get("validation") or {}).get("status") == "sard_metadata"]
    synthetic = [
        r
        for r in validated
        if (r.get("validation") or {}).get("status") == "synthetic_controlled"
        or r.get("synthetic") is True
        or str((r.get("provenance") or {}).get("source") or "").startswith("synthetic")
    ]
    unverified = [r for r in validated if (r.get("validation") or {}).get("status") == "unverified"]

    # Intersection analysis for the misleading 2230 figure.
    partially_and_real_world_flag = [
        r for r in partially if (r.get("provenance") or {}).get("real_world")
    ]

    report = {
        "status": "completed",
        "terminology": {
            "deprecated_field": "real_world_records",
            "deprecated_meaning_was": (
                "Previously counted provenance.real_world=True rows (2230), which are the same "
                "partially_verified CVE/MLVD pairs held out of supervised splits. That name overstated "
                "ground-truth certainty."
            ),
            "replacement_fields": [
                "partially_verified_cve_related_records",
                "confirmed_benchmark_label_records",
                "independently_verified_or_sard_metadata_records",
                "synthetic_controlled_records",
                "unverified_records",
            ],
            "policy": "Do not promote partially verified records to confirmed ground truth.",
        },
        "counts": {
            "validated_records": len(validated),
            "partially_verified_cve_related_records": len(partially),
            "partially_verified_with_real_world_flag": len(partially_and_real_world_flag),
            "confirmed_benchmark_label_records": len(benchmark),
            "sard_metadata_records": len(sard),
            "synthetic_controlled_records": len(synthetic),
            "unverified_records": len(unverified),
            "provenance_real_world_flag_total": len(real_world_flag),
            "held_split_records": len(held),
            "real_world_cve_split_records": len(real_world_cve),
            "supervised_train": len(train),
            "supervised_validation": len(validation),
            "supervised_test": len(test),
        },
        "validation_status_counts": dict(status_counts),
        "clarifications": [
            f"The figure 2230 refers to partially_verified CVE-related records "
            f"(also exposed as splits/real_world_cve.jsonl and held out of supervised training).",
            "These rows carry provenance.real_world=True but are NOT independently confirmed incident GT.",
            "Benchmark labels (OWASP etc.) and SARD metadata are separate trust tiers.",
            "Synthetic controlled samples are labeled for training but are not real-world incidents.",
        ],
        "supervised_exclusion": {
            "partially_verified_in_train": sum(
                1 for r in train if (r.get("validation") or {}).get("status") == "partially_verified"
            ),
            "note": "Partially verified CVE pairs must remain outside supervised train/val/test.",
        },
    }

    out = REPORTS_DIR / "data_quality"
    out.mkdir(parents=True, exist_ok=True)
    write_json(out / "dataset_provenance_report.json", report)
    (out / "dataset_provenance_report.md").write_text(_markdown(report), encoding="utf-8")
    return report


def _markdown(report: dict[str, Any]) -> str:
    counts = report.get("counts") or {}
    return f"""# Dataset provenance terminology

## Correction

The legacy field `real_world_records: 2230` counted `provenance.real_world=True` rows that are
**partially verified CVE-related** samples, not confirmed independent incident ground truth.

| trust tier | count |
| --- | --- |
| Partially verified CVE-related | {counts.get('partially_verified_cve_related_records')} |
| Confirmed benchmark labels | {counts.get('confirmed_benchmark_label_records')} |
| SARD metadata labels | {counts.get('sard_metadata_records')} |
| Synthetic controlled | {counts.get('synthetic_controlled_records')} |
| Unverified | {counts.get('unverified_records')} |

Policy: do **not** promote partially verified records to confirmed ground truth.

Clarifications:
{chr(10).join('- ' + c for c in (report.get('clarifications') or []))}
"""


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.parse_args()
    report = build_dataset_provenance_report()
    print(json.dumps({"status": report["status"], "counts": report["counts"]}, indent=2))


if __name__ == "__main__":
    main()
