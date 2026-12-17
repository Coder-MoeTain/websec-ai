"""Export the five evaluation tracks from the existing split manifest.

This does not assign records again. Training, validation, and test files
already in ``data/splits`` stay where they are.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from src.dataset.coverage import slice_assessment
from src.io_utils import iter_jsonl, write_json, write_jsonl
from src.paths import DATA_DIR, SPLITS_DIR

V2_SPLITS = DATA_DIR / "v2" / "splits"


def export_tracks(
    config_path: Path | None = None,
    records_path: Path | None = None,
    split_dir: Path | None = None,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    config_path = config_path or Path("configs/experiments.yaml")
    config = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    records_path = records_path or (DATA_DIR / "v2" / "records.jsonl")
    split_dir = split_dir or SPLITS_DIR
    records = [record for _, record, error in iter_jsonl(records_path) if record and not error]
    by_original = {record["original_sample_id"]: record for record in records}
    minimum = int(config.get("min_score_records", 20))
    destination = output_dir or V2_SPLITS
    destination.mkdir(parents=True, exist_ok=True)
    tracks: dict[str, Any] = {}
    for split_name in ("train", "validation", "test"):
        rows = _join(split_dir / f"{split_name}.jsonl", by_original)
        write_jsonl(destination / f"{split_name}.jsonl", rows)
        tracks[split_name] = len(rows)
    external = _join(split_dir / "external_juliet.jsonl", by_original)
    cross = _join(split_dir / "cross_project_test.jsonl", by_original)
    write_jsonl(destination / "external_juliet.jsonl", external)
    write_jsonl(destination / "cross_project_test.jsonl", cross)
    leakage = _leakage(records)
    manifest = {
        "track_a_in_domain": {
            "train": tracks["train"],
            "validation": tracks["validation"],
            "test": tracks["test"],
            "description": "In-domain benchmark split. OWASP test cases from the same suite are not a cross-project result.",
        },
        "track_b_cross_project": {
            "records": len(cross),
            "by_language": _language_assessment(cross, minimum),
            "description": "Whole NIST SARD projects held out of training.",
        },
        "track_c_cross_language": {
            "by_language": _language_assessment([record for record in records if record.get("split") == "test"], minimum),
            "description": "Language slices of the in-domain test split. A mixed-language token batch is not this track.",
        },
        "track_d_external": {
            "juliet_records": len(external),
            "fused_with_in_domain": False,
            "description": "Juliet stays untouched until final evaluation and is not merged with the in-domain score.",
        },
        "track_e_robustness": {
            "status": "not_scored",
            "transforms": config.get("robustness_transforms") or [],
            "reason": "Transforms exist. No frozen model has been scored on them.",
        },
        "leakage": leakage,
    }
    write_json(destination / "track_manifest.json", manifest)
    return manifest


def _join(path: Path, by_original: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows = []
    for _, record, error in iter_jsonl(path):
        if record and not error and record["sample_id"] in by_original:
            rows.append(by_original[record["sample_id"]])
    return rows


def _language_assessment(records: list[dict[str, Any]], minimum: int) -> dict[str, Any]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        grouped.setdefault(record["language"], []).append(_legacy_view(record))
    return {language: slice_assessment(rows, min_records=minimum) for language, rows in sorted(grouped.items())}


def _legacy_view(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "label": record["vulnerability_label"],
        "language": record["language"],
        "cwe_id": (record["cwe_labels"] or [None])[0],
        "synthetic": record.get("synthetic"),
        "provenance": {"source": (record.get("legacy") or {}).get("provenance", {}).get("source")},
    }


def _leakage(records: list[dict[str, Any]]) -> dict[str, Any]:
    places: dict[str, set[str]] = {}
    for record in records:
        split_name = record.get("split")
        if split_name not in {"train", "validation", "test"}:
            continue
        places.setdefault(str(record["split_group_id"]), set()).add(split_name)
    crossed = {group_id: sorted(names) for group_id, names in places.items() if len(names) > 1}
    return {"groups_in_multiple_in_domain_splits": len(crossed), "examples": list(crossed.items())[:10]}


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Export v2 evaluation tracks from the current splits.")
    parser.add_argument("--config", default="configs/experiments.yaml")
    args = parser.parse_args()
    manifest = export_tracks(Path(args.config))
    print(f"in-domain test records: {manifest['track_a_in_domain']['test']}")


if __name__ == "__main__":
    main()
