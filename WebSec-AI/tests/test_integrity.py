"""JSONL integrity and recovery tests."""

from __future__ import annotations

import json
from pathlib import Path

from src.dataset.integrity import audit_and_repair, _guess_sample_id, _try_recover
from src.io_utils import write_jsonl


def test_canonical_jsonl_files_pass_integrity():
    summary = audit_and_repair(repair=True)
    assert summary["canonical_pass"] is True
    assert summary["malformed_total"] == 0
    assert summary["invented_records"] == 0
    report = Path("reports/dataset/jsonl_integrity_report.json")
    assert report.is_file()
    assert (Path("reports/dataset/malformed_records.jsonl")).is_file()
    assert (Path("reports/dataset/recovery_report.md")).is_file()


def test_malformed_line_is_quarantined_and_original_preserved(tmp_path: Path, monkeypatch):
    data_dir = tmp_path / "data"
    reports = tmp_path / "reports"
    raw = data_dir / "raw" / "fixture"
    raw.mkdir(parents=True)
    reports.mkdir(parents=True)
    good = {
        "sample_id": "FIX-1",
        "language": "php",
        "cwe_id": "CWE-89",
        "vulnerability_type": "SQL Injection",
        "label": 1,
        "source_code": "<?php echo 1;\n",
        "code_location": {"start_line": 1, "end_line": 1},
        "explanation": "fixture",
        "remediation": "parameterize",
        "provenance": {"source": "nist-sard", "sard_identifier": "x", "source_reference": "a.php", "project_id": "sard:x", "group_id": "sard:x"},
        "validation": {"status": "sard_metadata", "method": "fixture"},
        "supervision_eligible": True,
        "synthetic": False,
    }
    write_jsonl(raw / "samples.jsonl", [good])
    broken = data_dir / "raw_dataset.jsonl"
    broken.write_text('{"sample_id": "FIX-1", "broken":\n', encoding="utf-8")
    for name in (
        "normalized_dataset.jsonl",
        "validated_dataset.jsonl",
        "excluded.jsonl",
        "unverified.jsonl",
        "malformed.jsonl",
        "validation_failures.jsonl",
    ):
        (data_dir / name).write_text("", encoding="utf-8")
    splits = data_dir / "splits"
    splits.mkdir()
    for name in ("train.jsonl", "validation.jsonl", "test.jsonl", "external_juliet.jsonl", "cross_project_test.jsonl"):
        (splits / name).write_text("", encoding="utf-8")
    (data_dir / "v2").mkdir()
    (data_dir / "v2" / "records.jsonl").write_text("", encoding="utf-8")

    import src.dataset.integrity as integrity

    monkeypatch.setattr(integrity, "DATA_DIR", data_dir)
    monkeypatch.setattr(integrity, "RAW_DIR", data_dir / "raw")
    monkeypatch.setattr(integrity, "REPORTS_DIR", reports)

    summary = integrity.audit_and_repair(repair=True)
    assert summary["malformed_total"] >= 1
    assert summary["recovered_total"] >= 1
    repaired = [json.loads(line) for line in broken.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert repaired[0]["sample_id"] == "FIX-1"
    assert repaired[0]["source_code"].startswith("<?php")
    assert (data_dir / "raw_dataset.jsonl.pre_repair.bak").is_file()


def test_guess_sample_id_and_missing_source_are_not_invented():
    assert _guess_sample_id('{"sample_id": "ABC-9", "x":') == "ABC-9"
    assert _try_recover('{"sample_id": "missing"}', {}) is None
