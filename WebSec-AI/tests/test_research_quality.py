"""Tests for checkpoint verification, thresholds, truncation audit, and LOLO planning."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.training.checkpoint_verify import verify_checkpoint
from src.training.cross_language_lolo import language_slice_status, plan_lolo_experiments
from src.training.metrics import binary_metrics
from src.training.threshold_calibration import apply_threshold
from src.reporting.token_truncation_audit import audit_truncation
from src.reporting.dataset_quality_report import build_dataset_quality_report
from src.web import services


def test_missing_checkpoint_verify(tmp_path: Path):
    report = verify_checkpoint(
        tmp_path / "nope.pt",
        config={"training": {"output_dir": str(tmp_path / "missing"), "base_model_dir": str(tmp_path / "base")}},
    )
    assert report["ok"] is False
    assert report["status"] == "missing"
    assert any("missing" in err.lower() for err in report["errors"])


def test_checkpoint_hash_mismatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    ckpt = tmp_path / "best.pt"
    ckpt.write_bytes(b"abc")
    base = tmp_path / "base"
    base.mkdir()
    (base / "config.json").write_text("{}", encoding="utf-8")
    for name in ("vocab.json", "merges.txt", "tokenizer_config.json"):
        (base / name).write_text("{}", encoding="utf-8")
    monkeypatch.setattr("src.training.checkpoint_verify.ROOT", tmp_path)
    # Force identity without requiring a real torch state dict by stubbing load path via include.
    report = verify_checkpoint(ckpt, expected_sha256="deadbeef", config={"training": {"output_dir": ".", "base_model_dir": "base", "max_sequence_length": 256}})
    assert report["ok"] is False
    assert report["status"] == "invalid"
    assert any("SHA-256 mismatch" in err for err in report["errors"])


def test_apply_threshold_and_confusion():
    probs = [0.1, 0.4, 0.6, 0.9]
    labels = [0, 0, 1, 1]
    preds = apply_threshold(probs, 0.5)
    metrics = binary_metrics(labels, preds)
    assert preds == [0, 0, 1, 1]
    assert metrics["false_negative"] == 0
    assert metrics["true_positive"] == 2


def test_threshold_no_test_leakage_documented():
    # Calibration module docstring/contract: validation only.
    import src.training.threshold_calibration as mod

    assert "validation" in (mod.__doc__ or "").lower()
    assert "test" in (mod.__doc__ or "").lower()


def test_lolo_plan_marks_insufficient_or_planned():
    plan = plan_lolo_experiments(min_records=20)
    assert plan["auto_train"] is False
    assert "leave-one-language-out" in plan["disclaimer"].lower()
    for lang, block in plan["experiments"].items():
        assert block["protocol"] == "leave_one_language_out"
        assert block["held_out_language"] == lang
        assert block["status"] in {"PLANNED", "INSUFFICIENT_DATA"}
        assert lang not in block["train_languages"]


def test_language_slice_status_mapping():
    assert language_slice_status({"status": "insufficient_data"}) == "INSUFFICIENT_DATA"
    assert language_slice_status({"codebert_finetuned": {"status": "scored"}}) == "EVALUATED"
    assert language_slice_status({"codebert_finetuned": {"status": "not_run"}}) == "NOT_EVALUATED"


def test_truncation_audit_runs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "truncation_summary.json").write_text(
        json.dumps(
            {
                "max_length": 256,
                "reported_records": 3,
                "truncated_before_focus": 3,
                "truncated_after_focus": 2,
                "region_exceeds_window": 2,
                "focused_records": 3,
            }
        ),
        encoding="utf-8",
    )
    (reports / "truncation_report.jsonl").write_text(
        json.dumps(
            {
                "split": "train",
                "language": "java",
                "cwe_id": "CWE-89",
                "truncated_before_focus": True,
                "truncated_after_focus": True,
                "tokens_untruncated": 400,
                "focus": {"focused": True, "region_exceeds_window": True},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr("src.reporting.token_truncation_audit.REPORTS_DIR", reports)
    report = audit_truncation()
    assert report["status"] == "completed"
    assert (reports / "data_quality" / "token_truncation_report.json").is_file()
    assert (reports / "data_quality" / "token_truncation_report.md").is_file()


def test_dataset_quality_report_builds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    reports = tmp_path / "reports"
    data = tmp_path / "data" / "splits"
    reports.mkdir()
    data.mkdir(parents=True)
    (reports / "dataset_quality_report.json").write_text(
        json.dumps({"validated_records": 10, "class_counts": {"vulnerable": 6, "secure": 4}}),
        encoding="utf-8",
    )
    (data / "train.jsonl").write_text(json.dumps({"label": 1, "language": "php", "source": "synthetic"}) + "\n", encoding="utf-8")
    (data / "split_manifest.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr("src.reporting.dataset_quality_report.REPORTS_DIR", reports)
    monkeypatch.setattr("src.reporting.dataset_quality_report.DATA_DIR", tmp_path / "data")
    report = build_dataset_quality_report()
    assert report["status"] == "completed"
    assert report["policy"]["do_not_promote_partially_verified"] is True


def test_stale_eval_message_contract(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    reports = tmp_path / "reports"
    reports.mkdir()
    models = tmp_path / "models" / "out"
    models.mkdir(parents=True)
    (models / "best.pt").write_bytes(b"checkpoint-bytes")
    (reports / "evaluation_results.json").write_text(
        json.dumps(
            {
                "evaluation_id": "eval-old",
                "checkpoint_sha256": "oldhash",
                "model_identity": {"checkpoint": {"sha256": "oldhash", "size_bytes": 1, "modified_at": "2020-01-01T00:00:00+00:00"}},
                "protocols": {"in_domain": {"codebert_finetuned": {"status": "scored"}}},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(services, "REPORTS_DIR", reports)
    monkeypatch.setattr(services, "ROOT", tmp_path)
    monkeypatch.setattr(services, "load_config", lambda: {"training": {"output_dir": "models/out", "base_model_dir": "models/base"}})
    freshness = services.evaluation_freshness()
    assert freshness["stale"] is True
    assert "Evaluation required" in freshness["message"]
