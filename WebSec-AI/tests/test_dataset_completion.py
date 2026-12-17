"""Dataset-only quality tests. No model or UI code is exercised here."""

from __future__ import annotations

import csv
from pathlib import Path

from src.dataset.completion_report import write_completion_reports
from src.dataset.deduplicate import _label_conflicts_from_clusters
from src.io_utils import iter_jsonl
from src.schema import supervision_allowed


def test_csv_matches_validated_jsonl():
    validated = {record["sample_id"]: record for _, record, error in iter_jsonl(Path("data/validated_dataset.jsonl")) if record and not error}
    with Path("data/dataset.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == len(validated)
    assert {row["sample_id"] for row in rows} == set(validated)
    for row in rows:
        record = validated[row["sample_id"]]
        assert (row.get("label_conflict", "").lower() == "true") == bool(record.get("label_conflict"))
        assert (row.get("supervision_eligible", "").lower() == "true") == (record.get("supervision_eligible") is True)
    index_path = Path("data/dataset_index.csv")
    assert index_path.is_file()
    with index_path.open(encoding="utf-8", newline="") as handle:
        index_rows = list(csv.DictReader(handle))
    assert len(index_rows) == len(validated)


def test_conflicts_are_excluded_from_supervised_splits():
    membership = {}
    for name in ("train", "validation", "test"):
        for _, record, error in iter_jsonl(Path(f"data/splits/{name}.jsonl")):
            if record and not error:
                membership[record["sample_id"]] = name
                assert supervision_allowed(record)
                assert not record.get("label_conflict")
    validated = [record for _, record, error in iter_jsonl(Path("data/validated_dataset.jsonl")) if record and not error]
    conflicts = [record for record in validated if record.get("label_conflict")]
    # Opposite-label exact/structural clusters must be marked and kept out of supervised splits.
    assert all(record["sample_id"] not in membership for record in conflicts)
    assert all(record.get("structural_cluster_id") for record in validated)


def test_structural_opposite_labels_are_conflicts():
    prepared = [
        {"record": {"sample_id": "A", "label": 0, "exact_cluster_id": "A", "structural_cluster_id": "S"}},
        {"record": {"sample_id": "B", "label": 1, "exact_cluster_id": "B", "structural_cluster_id": "S"}},
        {"record": {"sample_id": "C", "label": 1, "exact_cluster_id": "C", "structural_cluster_id": "C"}},
    ]
    conflicts = _label_conflicts_from_clusters(prepared)
    assert set(conflicts) == {"A", "B"}


def test_train_has_four_languages_and_ten_cwes():
    train = [record for _, record, error in iter_jsonl(Path("data/splits/train.jsonl")) if record and not error]
    assert {record["language"] for record in train} >= {"php", "python", "javascript", "java"}
    assert {record["cwe_id"] for record in train} >= {
        "CWE-89",
        "CWE-79",
        "CWE-78",
        "CWE-22",
        "CWE-502",
        "CWE-918",
        "CWE-287",
        "CWE-862",
        "CWE-798",
        "CWE-327",
    }


def test_completion_report_writes_verdict():
    payload = write_completion_reports()
    assert Path("reports/dataset_completion_verdict.md").is_file()
    assert Path("reports/language_cwe_coverage_matrix.csv").is_file()
    assert Path("reports/source_split_matrix.csv").is_file()
    assert "initial_finetune_ready" in payload["acceptance"]
    assert payload["csv_jsonl_consistency"]["matches_validated"] is True
