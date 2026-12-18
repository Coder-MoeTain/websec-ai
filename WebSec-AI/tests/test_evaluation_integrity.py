"""Tests for external evaluation integrity, leakage, LOLO isolation, and packaging."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.packaging.checkpoint_export import build_checkpoint_manifest
from src.reporting.cross_project_leakage_audit import build_cross_project_leakage_audit
from src.reporting.juliet_external_diagnostics import build_juliet_diagnostics, _independent_roc
from src.reporting.truncation_experiment_plan import build_truncation_experiment_plan
from src.training.cross_language_lolo import plan_lolo_experiments, prepare_lolo_experiment
from src.training.metrics import binary_metrics, probability_curves
from src.training.threshold_calibration import apply_threshold


def test_reversed_label_mapping_detection(tmp_path: Path):
    """Convention audit flags wholesale label reversal."""
    split = tmp_path / "external_juliet.jsonl"
    # Stored labels flipped relative to comments.
    rows = [
        {"sample_id": "a", "label": 0, "source_code": "void bad() { /* POTENTIAL FLAW */ sink(); }"},
        {"sample_id": "b", "label": 1, "source_code": "void good() { /* FIX: sanitized */ sink(); }"},
    ]
    split.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    eval_path = tmp_path / "evaluation_results.json"
    eval_path.write_text(
        json.dumps(
            {
                "protocols": {
                    "external_juliet": {
                        "codebert_finetuned": {
                            "status": "scored",
                            "prediction_arrays": {
                                "y_true": [0, 1],
                                "y_pred": [0, 1],
                                "p_vulnerable": [0.2, 0.8],
                                "sample_ids": ["a", "b"],
                            },
                            "roc_auc": 1.0,
                            "classification_threshold": 0.5,
                        }
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    reports = tmp_path / "reports"
    reports.mkdir()
    monkey_data = tmp_path
    # Patch paths via arguments only.
    from src.reporting import juliet_external_diagnostics as mod

    old_reports = mod.REPORTS_DIR
    mod.REPORTS_DIR = reports
    try:
        report = build_juliet_diagnostics(evaluation_path=eval_path, split_path=split)
    finally:
        mod.REPORTS_DIR = old_reports
    assert report["label_convention_audit"]["mismatch_count"] == 2
    assert report["label_convention_audit"]["label_mapping_reversed"] is True


def test_probability_column_mapping_and_roc():
    # Correct column: higher p_vuln for positives → AUC ~ 1
    y_true = [0, 0, 1, 1]
    p_correct = [0.1, 0.2, 0.8, 0.9]
    curves = probability_curves(y_true, p_correct)
    assert curves["roc_auc"] == pytest.approx(1.0)
    # Swapped column (using p_secure as if vulnerable) → AUC ~ 0
    p_swapped = [1.0 - p for p in p_correct]
    swapped = probability_curves(y_true, p_swapped)
    assert swapped["roc_auc"] == pytest.approx(0.0)
    indep = _independent_roc(y_true, p_correct)
    assert indep["sklearn_roc_auc"] == pytest.approx(1.0)
    assert indep["mann_whitney_auc"] == pytest.approx(1.0)
    assert indep["inverted_probability_roc_auc"] == pytest.approx(0.0)


def test_roc_auc_independent_matches_sklearn_on_juliet_like_scores():
    y_true = [1, 1, 1, 0, 0]
    # Inverted ranking similar to observed Juliet issue
    p_vuln = [0.6, 0.65, 0.7, 0.85, 0.9]
    indep = _independent_roc(y_true, p_vuln)
    assert indep["sklearn_roc_auc"] < 0.5
    assert indep["mann_whitney_auc"] == pytest.approx(indep["sklearn_roc_auc"], abs=1e-9)
    assert indep["inverted_probability_roc_auc"] > 0.5


def test_external_dataset_alignment(tmp_path: Path):
    split = tmp_path / "external_juliet.jsonl"
    rows = [
        {"sample_id": "WSA-1", "label": 1, "source_code": "/* POTENTIAL FLAW */ bad();"},
        {"sample_id": "WSA-2", "label": 0, "source_code": "/* FIX: */ good();"},
    ]
    split.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    eval_path = tmp_path / "evaluation_results.json"
    eval_path.write_text(
        json.dumps(
            {
                "protocols": {
                    "external_juliet": {
                        "codebert_finetuned": {
                            "prediction_arrays": {
                                "sample_ids": ["WSA-1", "WSA-2"],
                                "y_true": [1, 0],
                                "y_pred": [1, 1],
                                "p_vulnerable": [0.7, 0.8],
                            },
                            "classification_threshold": 0.35,
                            "roc_auc": 0.0,
                        }
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    from src.reporting import juliet_external_diagnostics as mod

    reports = tmp_path / "reports"
    reports.mkdir()
    old = mod.REPORTS_DIR
    mod.REPORTS_DIR = reports
    try:
        report = build_juliet_diagnostics(evaluation_path=eval_path, split_path=split)
    finally:
        mod.REPORTS_DIR = old
    assert report["alignment"]["lengths_match"] is True
    assert report["alignment"]["split_vs_array_label_mismatches"] == 0
    assert report["examples"]["false_positives"][0]["sample_id"] == "WSA-2"


def test_repository_leakage_audit_pass_or_report():
    report = build_cross_project_leakage_audit()
    assert report["status"] == "completed"
    assert report["sample_size"] == 98
    assert report["record_id_overlap"]["ok"] is True
    assert report["repository_level_separation"]["ok"] is True
    assert report["duplicate_code_overlap"]["ok"] is True
    assert report["patch_pair_leakage"]["ok"] is True
    assert "limited" in report["sample_size_disclosure"].lower() or "98" in report["sample_size_disclosure"]


def test_cross_language_experiment_isolation():
    plan = plan_lolo_experiments(min_records=20)
    assert plan["auto_train"] is False
    js = plan["experiments"]["javascript"]
    assert js["status"] == "INSUFFICIENT_DATA"
    for lang, block in plan["experiments"].items():
        assert lang not in (block.get("train_languages") or [])
        isolation = block.get("isolation") or {}
        assert isolation.get("held_out_absent_from_train") is True
        assert isolation.get("held_out_absent_from_validation") is True
        assert isolation.get("eval_only_held_out") is True
        assert block.get("dataset_manifest_sha256")
        assert "leave_one_language_out" == block.get("protocol")
    # Language-slice disclaimer present
    assert "not leave-one-language-out" in plan["disclaimer"].lower()


def test_prepare_lolo_does_not_auto_train():
    prepared = prepare_lolo_experiment("php")
    assert prepared["status"] in {"PLANNED", "INSUFFICIENT_DATA"}
    assert prepared.get("checkpoint") is None
    assert "--train" in prepared["train_command"]


def test_truncation_experiment_configs_do_not_change_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from src.reporting import truncation_experiment_plan as mod

    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "experiments").mkdir()
    reports = tmp_path / "reports"
    reports.mkdir()
    monkeypatch.setattr(mod, "CONFIG_DIR", cfg)
    monkeypatch.setattr(mod, "REPORTS_DIR", reports)
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    monkeypatch.setattr(
        mod,
        "load_config",
        lambda: {"training": {"max_sequence_length": 256, "output_dir": "models/x"}, "model": {"max_sequence_length": 256}},
    )
    # Avoid reading missing train.yaml
    (cfg / "train.yaml").write_text("epochs: 3\n", encoding="utf-8")
    plan = build_truncation_experiment_plan(write_configs=True)
    assert plan["default_unchanged"] is True
    assert plan["default_max_sequence_length"] == 256
    assert plan["auto_train"] is False
    for length in (256, 384, 512):
        assert (cfg / "experiments" / "truncation" / f"truncation_{length}.yaml").is_file()
    assert plan["experiments"]["truncation_256"]["is_current_default"] is True
    assert plan["experiments"]["truncation_512"]["is_current_default"] is False


def test_checkpoint_packaging_missing_and_manifest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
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
            "training": {"output_dir": "models/finetuned/_retired_codebert_vuln", "base_model_dir": "models/base/_retired_codebert_base", "max_sequence_length": 256},
            "model": {"repository": "RETIRED_CODEBERT_BASE", "local_dir": "models/base/_retired_codebert_base"},
        },
    )

    def fake_verify(checkpoint, config=None):
        path = Path(checkpoint)
        return {
            "ok": False,
            "status": "missing",
            "checkpoint": str(path),
            "errors": [f"Checkpoint not found: {path}"],
            "sha256": None,
            "identity": None,
        }

    monkeypatch.setattr(mod, "verify_checkpoint", fake_verify)
    package = build_checkpoint_manifest(include_weights=False, destination=reports / "exports" / "checkpoint_package")
    assert package["weights_included_in_package"] is False
    assert package["checkpoint_present_on_disk"] is False
    assert "NOT included" in package["claim"]
    assert (reports / "exports" / "checkpoint_package" / "CHECKPOINT_MANIFEST.json").is_file()

    with pytest.raises(FileNotFoundError):
        build_checkpoint_manifest(include_weights=True, destination=reports / "exports" / "fail")


def test_apply_threshold_secure_vulnerable_recalls():
    y_true = [0, 0, 1, 1]
    probs = [0.2, 0.8, 0.4, 0.9]
    preds = apply_threshold(probs, 0.5)
    metrics = binary_metrics(y_true, preds)
    # FP on second secure, FN on first vulnerable
    assert metrics["false_positive"] == 1
    assert metrics["false_negative"] == 1
    assert metrics["specificity"] == pytest.approx(0.5)
    assert metrics["recall"] == pytest.approx(0.5)
