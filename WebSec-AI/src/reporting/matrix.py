"""Readiness matrix for the three research objectives.

A dimension is not marked completed because its modules import.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.paths import REPORTS_DIR


def readiness_matrix(
    language_report: dict[str, Any],
    cwe_report: dict[str, Any],
    track_manifest: dict[str, Any],
    parser_languages: list[str],
    *,
    jsonl_integrity_pass: bool | None = None,
    neural_training_completed: bool = False,
    ablation_completed: bool = False,
) -> dict[str, Any]:
    weak_languages = [
        language
        for language, row in language_report.items()
        if row.get("independent_non_synthetic", 0) < 20 or row.get("by_split", {}).get("test", 0) < 20
    ]
    missing_test = [cwe_id for cwe_id, row in cwe_report.items() if row.get("test_records", 0) < 20]
    multi_label = sum(int(row.get("multi_label_records", 0)) for row in cwe_report.values())
    leakage = int((track_manifest.get("leakage") or {}).get("groups_in_multiple_in_domain_splits", 0))
    independent_ok = not weak_languages
    multi_language_status = "completed" if independent_ok and len(parser_languages) == 4 else "partially_completed"
    ten_cwe_status = "completed" if not missing_test else "partially_completed"
    phd_status = "partially_completed"
    if (
        jsonl_integrity_pass
        and leakage == 0
        and neural_training_completed
        and ablation_completed
    ):
        phd_status = "completed"
    elif jsonl_integrity_pass is False:
        phd_status = "blocked"
    return {
        "dataset_integrity": {
            "status": "completed" if jsonl_integrity_pass else ("blocked" if jsonl_integrity_pass is False else "insufficient_evidence"),
            "jsonl_integrity_pass": jsonl_integrity_pass,
        },
        "multi_language": {
            "status": multi_language_status,
            "parsers": {"status": "completed" if len(parser_languages) == 4 else "partially_completed", "languages": parser_languages},
            "independent_coverage": {
                "status": "completed" if independent_ok else "insufficient_evidence",
                "languages_below_threshold": weak_languages,
            },
            "reason": (
                "All four languages have independent labeled coverage."
                if independent_ok
                else "Parsers run for the four languages. Independent train and test coverage is not sufficient in every language."
            ),
        },
        "ten_cwe": {
            "status": ten_cwe_status,
            "cwe_with_fewer_than_20_in_domain_test_records": missing_test,
            "multi_label_records_in_supervised_data": multi_label,
            "multi_label_software": "completed",
            "reason": (
                "The ten labels exist in the taxonomy and the loss. Independent test support is missing for some categories, "
                "and multi-label rows were not present in the migrated supervised data."
            ),
        },
        "phd_experimental": {
            "status": phd_status,
            "in_domain_group_overlap": leakage,
            "neural_model_trained": neural_training_completed,
            "ablations_completed": ablation_completed,
            "reason": (
                "Splits, linear baselines, bootstrap tests, and JSONL integrity exist. "
                "Neural training, scanner comparisons, and the planned ablations were not run."
            ),
        },
    }


def write_matrix(payload: dict[str, Any], destination: Path | None = None) -> Path:
    destination = destination or (REPORTS_DIR / "dataset" / "readiness_matrix.json")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return destination
