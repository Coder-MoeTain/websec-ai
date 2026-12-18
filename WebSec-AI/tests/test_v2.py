"""WebSec-AI v2 behavior. These tests do not train classifiers and do not invent dataset rows."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
import torch
import yaml
from transformers import RobertaConfig, RobertaModel

from src.analysis.ast.extract import analyze_source
from src.analysis.localization.lines import line_iou
from src.dataset.migrate import migrate
from src.dataset.quality.audit import audit
from src.dataset.schema_v2 import supervised_v2, validate_v2
from src.dataset.sources.base import UnsupportedSourceFormat
from src.dataset.sources.candidates import parse_candidate_file
from src.dataset.sources.semgrep import normalize as normalize_semgrep
from src.dataset.splitting.tracks import _leakage, export_tracks
from src.dataset.taxonomy.load import canonicalize_cwe, load_taxonomy
from src.evaluation.binary import binary_evaluation
from src.evaluation.localization import localization_evaluation
from src.evaluation.multilabel import multilabel_evaluation
from src.evaluation.robustness import robustness_variants
from src.explainability.explain import explain_record
from src.model.calibration import fit_temperature
from src.model.long_context import aggregate_window_scores, truncation_report
from src.model.lora import attach_lora
from src.model.multitask import build_multitask
from src.training.callbacks import EarlyStopping, load_checkpoint, save_checkpoint
from src.training.objectives import multitask_loss
from src.training.train_multitask import run_optimizer_steps

ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable


def _tiny_encoder():
    config = RobertaConfig(
        hidden_size=32,
        num_hidden_layers=1,
        num_attention_heads=4,
        intermediate_size=64,
        vocab_size=100,
        max_position_embeddings=64,
    )
    return RobertaModel(config)


def _record(**overrides):
    record = {
        "sample_id": "WSA2-000001",
        "language": "python",
        "source_code": "def run(name):\n    return name\n",
        "vulnerability_label": 1,
        "cwe_labels": ["CWE-89"],
        "vulnerability_type": "SQL Injection",
        "code_location": {"start_line": 1, "end_line": 2},
        "source_location": "fixture",
        "source_project": "fixture",
        "source_repository": "fixture",
        "source_revision": None,
        "original_sample_id": "WSA-000001",
        "provenance_type": "synthetic",
        "license": "MIT",
        "annotation_method": "test",
        "annotation_confidence": None,
        "verification_status": "verified",
        "explanation": "A fixture.",
        "remediation": "Use a parameter.",
        "related_sample_ids": [],
        "split_group_id": "group-1",
        "dataset_version": "2.0.0",
        "supervision_eligible": True,
        "synthetic": True,
    }
    record.update(overrides)
    return record


def test_taxonomy_covers_ten_cwes_and_leaves_unknowns_unmapped():
    taxonomy = load_taxonomy()
    assert len(taxonomy["categories"]) == 10
    assert canonicalize_cwe("CWE-23") == "CWE-22"
    assert canonicalize_cwe("CWE-328") is None


def test_four_languages_parse_with_tree_sitter():
    samples = {
        "python": "def view(request):\n    return request\n",
        "javascript": "function handler(input) { return input; }\n",
        "java": "class Item { void run(String input) { return; } }\n",
        "php": "<?php function run($input) { return $input; }\n",
    }
    for language, source in samples.items():
        parsed = analyze_source(source, language)
        assert parsed["parser"] == "tree-sitter"
        assert parsed["syntax_errors"] == 0
        assert parsed["functions"] or parsed["classes"]


def test_framework_hints_are_tags_not_coverage_claims():
    parsed = analyze_source("from flask import request\n", "python")
    assert "flask" in parsed["framework_hints"]
    assert analyze_source("const express = require('express');\n", "javascript")["context"] == "backend"


def test_invalid_syntax_is_reported():
    parsed = analyze_source("def broken(:\n", "python")
    assert parsed["parser"] == "tree-sitter"
    assert parsed["syntax_errors"] > 0


def test_multilabel_and_unknown_records():
    multi = _record(cwe_labels=["CWE-89", "CWE-79"], vulnerability_type="SQL Injection")
    assert validate_v2(multi) == []
    unknown = _record(cwe_labels=[], vulnerability_type="unknown", vulnerability_label=None, supervision_eligible=False)
    assert validate_v2(unknown) == []
    assert supervised_v2(unknown) is False
    empty = _record(source_code="  \n")
    assert any("empty" in reason for reason in validate_v2(empty))


def test_unknown_cwe_targets_do_not_change_the_loss():
    logits = torch.zeros((1, 10), requires_grad=True)
    outputs = {
        "binary_logits": torch.zeros((1, 2), requires_grad=True),
        "cwe_logits": logits,
        "start_logits": torch.zeros((1, 4), requires_grad=True),
        "end_logits": torch.zeros((1, 4), requires_grad=True),
    }
    shared = {
        "binary_labels": torch.tensor([1]),
        "binary_mask": torch.tensor([0.0]),
        "cwe_mask": torch.zeros((1, 10)),
        "start_positions": torch.zeros(1, dtype=torch.long),
        "end_positions": torch.zeros(1, dtype=torch.long),
        "localization_mask": torch.zeros(1),
    }
    secure = multitask_loss(outputs, {**shared, "cwe_targets": torch.zeros((1, 10))}, {"binary": 0.0, "cwe": 1.0, "localization": 0.0})
    vulnerable = multitask_loss(outputs, {**shared, "cwe_targets": torch.ones((1, 10))}, {"binary": 0.0, "cwe": 1.0, "localization": 0.0})
    assert float(secure["loss"]) == float(vulnerable["loss"]) == 0.0


def test_duplicate_audit_keeps_both_rows(tmp_path: Path):
    first = _record(sample_id="WSA2-000001", original_sample_id="a")
    second = _record(sample_id="WSA2-000002", original_sample_id="b", vulnerability_label=0)
    path = tmp_path / "records.jsonl"
    path.write_text("".join(json.dumps(row) + "\n" for row in (first, second)), encoding="utf-8")
    summary = audit(path, tmp_path / "reports")
    assert summary["records_removed"] == 0
    assert summary["duplicate_clusters"]["exact"] >= 1
    assert (tmp_path / "reports" / "conflicting_labels.jsonl").is_file()


def test_group_leakage_is_visible():
    rows = [
        {"split_group_id": "same", "split": "train"},
        {"split_group_id": "same", "split": "test"},
        {"split_group_id": "other", "split": "train"},
    ]
    assert _leakage(rows)["groups_in_multiple_in_domain_splits"] == 1


def test_project_track_export_does_not_mix_groups(tmp_path: Path):
    records = [
        _record(sample_id="WSA2-000001", original_sample_id="train-1", split="train", split_group_id="p1"),
        _record(sample_id="WSA2-000002", original_sample_id="test-1", split="test", split_group_id="p2", vulnerability_label=0),
    ]
    records_path = tmp_path / "records.jsonl"
    records_path.write_text("".join(json.dumps(row) + "\n" for row in records), encoding="utf-8")
    split_dir = tmp_path / "splits"
    split_dir.mkdir()
    (split_dir / "train.jsonl").write_text(json.dumps({"sample_id": "train-1"}) + "\n", encoding="utf-8")
    (split_dir / "validation.jsonl").write_text("", encoding="utf-8")
    (split_dir / "test.jsonl").write_text(json.dumps({"sample_id": "test-1"}) + "\n", encoding="utf-8")
    config = tmp_path / "experiments.yaml"
    config.write_text("min_score_records: 20\nrobustness_transforms: []\n", encoding="utf-8")
    manifest = export_tracks(config, records_path, split_dir, tmp_path / "out")
    assert manifest["leakage"]["groups_in_multiple_in_domain_splits"] == 0
    assert manifest["track_d_external"]["fused_with_in_domain"] is False


def test_gradient_accumulation_counts_the_remainder():
    model = build_multitask(_tiny_encoder(), cwe_count=10)
    batch = {
        "input_ids": torch.ones((2, 8), dtype=torch.long),
        "attention_mask": torch.ones((2, 8), dtype=torch.long),
        "binary_labels": torch.tensor([1, 0]),
        "binary_mask": torch.ones(2),
        "cwe_targets": torch.zeros((2, 10)),
        "cwe_mask": torch.ones((2, 10)),
        "start_positions": torch.zeros(2, dtype=torch.long),
        "end_positions": torch.ones(2, dtype=torch.long),
        "localization_mask": torch.zeros(2),
    }
    result = run_optimizer_steps(model, [batch, batch, batch], accumulation=2)
    assert result["optimizer_steps"] == 2
    assert result["expected_steps"] == 2


def test_checkpoint_round_trip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("WEBSEC_TRUSTED_CHECKPOINT_DIRS", str(tmp_path))
    model = build_multitask(_tiny_encoder(), cwe_count=10)
    path = tmp_path / "checkpoint.pt"
    save_checkpoint(model, path, {"epoch": 1})
    restored = build_multitask(_tiny_encoder(), cwe_count=10)
    metadata = load_checkpoint(restored, path)
    assert metadata["epoch"] == 1
    model.eval()
    restored.eval()
    tokens = torch.ones((1, 4), dtype=torch.long)
    left = model(tokens, tokens)
    right = restored(tokens, tokens)
    assert torch.allclose(left["binary_logits"], right["binary_logits"])


def test_lora_attaches_to_attention_projections():
    encoder = _tiny_encoder()
    result = attach_lora(encoder, rank=4)
    assert result["attached"] > 0


def test_early_stopping_uses_validation_score_only():
    stopper = EarlyStopping(patience=2)
    assert stopper.update(0.2) is False
    assert stopper.update(0.1) is False
    assert stopper.update(0.1) is True


def test_long_context_and_localization():
    class FakeTokenizer:
        def __call__(self, text, add_special_tokens=True, truncation=False):
            return {"input_ids": list(range(len(text)))}

    record = _record(source_code="alpha\nbeta vulnerable\ngamma\n", code_location={"start_line": 2, "end_line": 2})
    measured = truncation_report([record], FakeTokenizer(), [8, 200])
    assert measured["status"] == "measured"
    assert measured["lengths"][0]["truncated_samples"] == 1
    assert truncation_report([record], None, [8])["status"] == "not_run"
    assert line_iou({"start_line": 2, "end_line": 4}, {"start_line": 3, "end_line": 3}) == pytest.approx(1 / 3)
    assert line_iou(None, {"start_line": 1, "end_line": 1}) is None
    report = localization_evaluation([{"start_line": 1, "end_line": 1}], [{"start_line": 1, "end_line": 1}])
    assert report["mean_iou"] == 1
    aggregated = aggregate_window_scores(
        [
            {"vulnerable_probability": 0.2, "cwe_probabilities": {"CWE-89": 0.1}, "positive": False, "start_line": 1, "end_line": 2},
            {"vulnerable_probability": 0.8, "cwe_probabilities": {"CWE-89": 0.7}, "positive": True, "start_line": 3, "end_line": 4},
        ]
    )
    assert aggregated["vulnerable_probability"] == 0.8
    assert aggregated["positive_windows"] == [{"start_line": 3, "end_line": 4}]


def test_undefined_metrics_stay_null():
    single = binary_evaluation([1, 1], [1, 1], [0.9, 0.8])
    assert single["roc_auc"] is None
    assert single["specificity"] is None
    labels = [[0, 0], [0, 0]]
    multi = multilabel_evaluation(labels, labels, ["CWE-89", "CWE-79"])
    assert multi["per_cwe"]["CWE-89"]["status"] == "insufficient_data"
    assert multi["per_cwe"]["CWE-89"]["f1"] is None


def test_temperature_is_not_fit_on_one_class():
    assert fit_temperature([[0.2, 0.8], [0.4, 0.6]], [1, 1])["status"] == "not_run"


def test_explanation_does_not_invent_a_path():
    report = explain_record(_record(source_code="def run():\n    return 1\n", cwe_labels=["CWE-89"]))
    assert report["model_confidence"] is None
    assert report["model_confidence_is_verification"] is False
    assert report["evidence"] == []
    assert "not a claim" in report["reason"]


def test_candidate_parser_rejects_unknown_formats(tmp_path: Path):
    bad = tmp_path / "data.csv"
    bad.write_text("a,b\n", encoding="utf-8")
    with pytest.raises(UnsupportedSourceFormat):
        parse_candidate_file(bad)
    good = tmp_path / "sample.jsonl"
    good.write_text(json.dumps({"id": "1", "language": "c", "cwe": "CWE-119", "label": 1, "code": "int a;"}) + "\n", encoding="utf-8")
    rows = parse_candidate_file(good)
    assert rows[0]["language"] == "c"


def test_semgrep_adapter_cannot_promote_records():
    record = {"sample_id": "s", "validation": {"status": "benchmark_label"}, "supervision_eligible": True}
    normalize_semgrep([record])
    assert record["validation"]["status"] == "unverified"
    assert record["supervision_eligible"] is False


def test_robustness_variants_keep_the_original_text():
    source = "def run(user_input):\n    return user_input\n"
    variants = robustness_variants(source, "python")
    assert "return user_input" in variants["comment_insertion"]
    assert variants["scored"] is False
    assert variants["variable_renaming"] is not None


def test_documented_commands_do_not_train(tmp_path: Path):
    collect = subprocess.run([PYTHON, "-m", "src.dataset.collect", "--config", "configs/collection.yaml"], cwd=ROOT, check=False, capture_output=True, text=True)
    assert collect.returncode == 0, collect.stderr
    assert "imported_records" in collect.stdout
    training = subprocess.run([PYTHON, "-m", "src.training.train_multitask"], cwd=ROOT, check=False, capture_output=True, text=True)
    assert training.returncode == 0, training.stderr
    assert "not started" in training.stdout.lower()
    stats = subprocess.run([PYTHON, "-m", "src.evaluation.statistics", "--predictions", str(tmp_path / "missing.json"), "--output", str(tmp_path / "stats.json")], cwd=ROOT, check=False, capture_output=True, text=True)
    assert stats.returncode == 0, stats.stderr
    ablation = subprocess.run([PYTHON, "-m", "src.evaluation.ablation", "--baselines", str(tmp_path / "missing.json"), "--output", str(tmp_path / "ablation.json")], cwd=ROOT, check=False, capture_output=True, text=True)
    assert ablation.returncode == 0, ablation.stderr


def test_migration_does_not_touch_v1(tmp_path: Path):
    source = tmp_path / "validated.jsonl"
    original = {
        "sample_id": "WSA-000001",
        "language": "java",
        "cwe_id": "CWE-89",
        "label": 1,
        "source_code": "void run() {}\n",
        "code_location": {"start_line": 1, "end_line": 1},
        "explanation": "Fixture.",
        "remediation": "Parameterize.",
        "provenance": {"source": "synthetic", "project_id": "pair", "family_id": "pair", "license": "MIT", "pair_id": "pair"},
        "validation": {"status": "synthetic_controlled", "method": "fixture"},
        "supervision_eligible": True,
        "synthetic": True,
        "label_conflict": False,
    }
    text = json.dumps(original) + "\n"
    source.write_text(text, encoding="utf-8")
    summary = migrate(source, tmp_path / "v2" / "records.jsonl", tmp_path / "splits")
    assert summary["invented_records"] == 0
    assert source.read_text(encoding="utf-8") == text
    migrated = json.loads((tmp_path / "v2" / "records.jsonl").read_text(encoding="utf-8"))
    assert migrated["dataset_version"] == "2.0.0"
    assert migrated["original_sample_id"] == "WSA-000001"
    assert validate_v2(migrated) == []


def test_collection_config_blocks_uninspected_corpora():
    document = yaml.safe_load((ROOT / "configs" / "collection.yaml").read_text(encoding="utf-8"))
    assert document["import_uninspected_sources"] is False
    assert document["candidates"]["cvefixes"]["local_path"] is None
