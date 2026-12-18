"""Tests for Juliet extraction, provenance terminology, CWE metadata, and isolation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.dataset.sources.nist_sard import extract_juliet_methods
from src.reporting.cross_project_leakage_audit import build_cross_project_leakage_audit
from src.reporting.dataset_provenance_report import build_dataset_provenance_report
from src.reporting.token_truncation_audit import audit_truncation
from src.reporting.validation_threshold_diagnosis import build_validation_threshold_diagnosis
from src.packaging.checkpoint_export import build_checkpoint_manifest


SAMPLE_JULIET = r"""
public class CWE23_Relative_Path_Traversal__Environment_01 extends AbstractTestCase {
    public void bad() throws Throwable {
        String data;
        /* POTENTIAL FLAW: Read data from an environment variable */
        data = System.getenv("ADD");
        sink(data);
    }

    private void goodG2B() throws Throwable {
        String data = "foo";
        /* goodG2B keeps a bad sink with a safe source — ambiguous binary label */
        sink(data);
    }

    private void good1() throws Throwable {
        String data;
        /* FIX: Use a hardcoded string */
        data = "foo";
        sink(data);
    }
}
"""


def test_juliet_method_extraction_labels():
    found = extract_juliet_methods(SAMPLE_JULIET)
    by_name = {name: label for name, _src, label in found}
    assert by_name.get("bad") == 1
    assert by_name.get("good1") == 0
    assert "goodG2B" not in by_name  # ambiguous skipped


def test_full_context_vs_window_prediction_contract():
    # Scoring contract: skip_windows skips overlapping metrics; otherwise both are produced.
    import inspect
    from src.training import evaluate as ev

    source = inspect.getsource(ev._score_model)
    assert "skip_windows" in source
    assert "overlapping_windows" in source
    assert "full_context_window_agreement" in source


def test_dataset_provenance_terminology():
    report = build_dataset_provenance_report()
    counts = report["counts"]
    assert counts["partially_verified_cve_related_records"] == 2230
    assert counts["partially_verified_with_real_world_flag"] == 2230
    assert "deprecated_field" in report["terminology"]
    assert report["terminology"]["deprecated_field"] == "real_world_records"
    assert counts["supervised_train"] > 0
    assert report["supervised_exclusion"]["partially_verified_in_train"] == 0


def test_cross_project_subset_reporting():
    report = build_cross_project_leakage_audit()
    assert report["subset_of_in_domain_test"] is True
    assert report["not_an_independent_external_dataset"] is True
    assert report["sample_size"] == 98
    assert report["repository_project_count"] == report["repository_level_separation"]["cross_project_count"]
    assert "NOT an independent external dataset" in report["sample_size_disclosure"]
    assert report["record_id_overlap"]["subset_of_in_domain_test"] is True


def test_cwe_metadata_preservation_in_truncation_audit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from src.reporting import token_truncation_audit as mod

    reports = tmp_path / "reports"
    data = tmp_path / "data" / "splits"
    reports.mkdir()
    data.mkdir(parents=True)
    (reports / "truncation_summary.json").write_text(json.dumps({"reported_records": 1, "max_length": 256}), encoding="utf-8")
    # Historical row without cwe_id
    (reports / "truncation_report.jsonl").write_text(
        json.dumps(
            {
                "sample_id": "S1",
                "split": "train",
                "language": "java",
                "truncated_before_focus": True,
                "truncated_after_focus": True,
                "tokens_untruncated": 400,
                "focus": {"focused": True, "region_exceeds_window": True},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (data / "train.jsonl").write_text(
        json.dumps({"sample_id": "S1", "label": 1, "language": "java", "cwe_id": "CWE-89", "source_code": "x"}) + "\n",
        encoding="utf-8",
    )
    (data / "validation.jsonl").write_text("", encoding="utf-8")
    monkeypatch.setattr(mod, "REPORTS_DIR", reports)
    monkeypatch.setattr(mod, "DATA_DIR", tmp_path / "data")
    report = audit_truncation()
    assert "CWE-89" in report["by_cwe"]
    assert report["cwe_metadata"]["source_counts"].get("joined_from_split_metadata") == 1


def test_threshold_calibration_isolation():
    report = build_validation_threshold_diagnosis()
    assert report["split"] == "validation"
    assert report["isolation"]["uses_validation_only"] is True
    assert report["isolation"]["test_used"] is False
    assert report["isolation"]["juliet_used"] is False
    if report["status"] == "completed":
        assert "0.35" in report["comparison"]
        assert "0.5" in report["comparison"]


def test_checkpoint_reproducibility_manifest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from src.packaging import checkpoint_export as mod

    reports = tmp_path / "reports"
    data = tmp_path / "data" / "splits"
    reports.mkdir(parents=True)
    data.mkdir(parents=True)
    (data / "split_manifest.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    monkeypatch.setattr(mod, "REPORTS_DIR", reports)
    monkeypatch.setattr(mod, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(
        mod,
        "load_config",
        lambda: {
            "training": {
                "output_dir": "models/finetuned/_retired_codebert_vuln",
                "base_model_dir": "models/base/_retired_codebert_base",
                "max_sequence_length": 256,
            },
            "model": {"repository": "RETIRED_CODEBERT_BASE", "local_dir": "models/base/_retired_codebert_base"},
        },
    )

    def fake_verify(checkpoint, config=None):
        return {
            "ok": False,
            "status": "missing",
            "checkpoint": str(checkpoint),
            "errors": ["missing"],
            "sha256": None,
            "identity": None,
        }

    monkeypatch.setattr(mod, "verify_checkpoint", fake_verify)
    package = build_checkpoint_manifest(include_weights=False)
    assert package["weights_included_in_package"] is False
    assert "NOT included" in package["claim"]
    assert (reports / "exports" / "checkpoint_package" / "CHECKPOINT_MANIFEST.json").is_file()
