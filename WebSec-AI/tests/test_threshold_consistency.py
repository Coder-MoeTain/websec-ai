"""Threshold binding, label order, and decision boundaries."""

from __future__ import annotations

import inspect
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import torch

from src.model.inference import predict_label
from src.model.labels import LABEL_NAMES, classify_vulnerable
from src.training import lineage
from src.training.lineage import read_bound_split, resolve_detection_threshold
from src.training.metrics import grouped_metrics
from src.training import threshold_calibration as calibration


class _Tokenizer:
    def encode(self, source: str, max_length: int = 256, **_kwargs):
        return SimpleNamespace(
            input_ids=[1, 2, 3],
            attention_mask=[1, 1, 1],
            truncated=len(source) > max_length,
            region_truncated=False,
        )


class _FixedModel(torch.nn.Module):
    def __init__(self, logit_vulnerable: float) -> None:
        super().__init__()
        self.logit_vulnerable = logit_vulnerable
        self.pooling = "test"

    def forward(self, input_ids, attention_mask):
        del input_ids, attention_mask
        return torch.tensor([[0.0, self.logit_vulnerable]])


def test_threshold_boundaries_below_equal_and_above():
    threshold = 0.35
    assert classify_vulnerable(0.349999, threshold) == 0
    assert classify_vulnerable(0.35, threshold) == 1
    assert classify_vulnerable(0.350001, threshold) == 1
    below = predict_label(_FixedModel(-2.0), _Tokenizer(), "x = 1", "cpu", threshold=0.35)
    above = predict_label(_FixedModel(2.0), _Tokenizer(), "x = 1", "cpu", threshold=0.35)
    assert below["probabilities"][0] > below["probabilities"][1]
    assert above["probabilities"][1] > above["probabilities"][0]
    assert below["label_name"] == LABEL_NAMES[0] == "secure"
    assert above["label_name"] == LABEL_NAMES[1] == "vulnerable"
    assert below["decision"] == "threshold"
    assert above["decision"] == "threshold"


def test_equal_probability_uses_threshold_not_argmax():
    # Equal logits make both probabilities 0.5. At threshold 0.5 the vulnerable class is selected.
    result = predict_label(_FixedModel(0.0), _Tokenizer(), "x = 1", "cpu", threshold=0.5)
    assert result["probabilities"][0] == pytest.approx(result["probabilities"][1])
    assert result["label"] == 1


def test_stale_threshold_artifact_is_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    artifact = tmp_path / "selected_threshold.json"
    artifact.write_text(
        json.dumps(
            {
                "threshold": 0.35,
                "checkpoint_sha256": "old",
                "validation_sha256": "old-validation",
                "dataset_manifest_sha256": "old-manifest",
                "config_sha256": "old-config",
                "label_mapping": {"0": "secure", "1": "vulnerable"},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr("src.training.lineage.validation_split_sha256", lambda: "current-validation")
    monkeypatch.setattr("src.training.lineage.dataset_manifest_sha256", lambda: "current-manifest")
    monkeypatch.setattr("src.training.lineage.training_config_sha256", lambda _config: "current-config")
    monkeypatch.setattr("src.training.lineage._runtime_config", lambda config=None: {"training": {}}, raising=False)
    binding = resolve_detection_threshold(checkpoint_sha256="current", config={"training": {}}, artifact_path=artifact)
    assert binding["accepted"] is False
    assert "checkpoint_hash_mismatch" in binding["errors"]
    assert "validation_hash_mismatch" in binding["errors"]
    assert binding["threshold"] == 0.35


def test_unbound_threshold_artifact_is_rejected(tmp_path: Path):
    artifact = tmp_path / "selected_threshold.json"
    artifact.write_text(json.dumps({"threshold": 0.35, "checkpoint_sha256": "abc"}), encoding="utf-8")
    binding = resolve_detection_threshold(checkpoint_sha256="abc", config={"training": {"seed": 1}}, artifact_path=artifact)
    assert binding["accepted"] is False
    assert "threshold_artifact_unbound" in binding["errors"]


def test_calibration_does_not_read_juliet_or_test(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    seen: list[str] = []

    def _read(name: str, *, manifest_sha256: str):
        seen.append(name)
        assert manifest_sha256 == "manifest"
        raise ValueError("Validation split has invalid bytes.")

    monkeypatch.setattr(calibration, "verify_checkpoint", lambda *_a, **_k: {
        "ok": True, "sha256": "abc", "dataset_manifest_sha256": "manifest",
    })
    monkeypatch.setattr(calibration, "read_bound_split", _read)
    with pytest.raises(ValueError, match="Validation split"):
        calibration.calibrate_threshold(checkpoint=tmp_path / "best.pt", config={"training": {"max_sequence_length": 8}})
    assert seen == ["validation"]
    source = inspect.getsource(calibration)
    assert "external_juliet" not in source


def test_bound_split_reads_attested_bytes_and_preserves_unicode_lines(tmp_path, monkeypatch):
    monkeypatch.setattr(lineage, "DATA_DIR", tmp_path)
    root = tmp_path / "splits"
    root.mkdir()
    row = {"source_code": "a\u2028b\u0085c", "label": 0}
    split = root / "validation.jsonl"
    raw = (json.dumps(row, ensure_ascii=False) + "\n").encode()
    split.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    manifest = {"files": {"validation": {"records": 1, "sha256": digest}}}
    manifest_raw = json.dumps(manifest).encode()
    (root / "split_manifest.json").write_bytes(manifest_raw)
    bound_to = hashlib.sha256(manifest_raw).hexdigest()
    assert read_bound_split("validation", manifest_sha256=bound_to) == ([row], digest, manifest)
    split.write_bytes(raw.replace(b"a", b"x", 1))
    with pytest.raises(ValueError, match="split bytes"):
        read_bound_split("validation", manifest_sha256=bound_to)
    with pytest.raises(ValueError, match="manifest differs"):
        read_bound_split("validation", manifest_sha256="wrong-manifest")


def test_grouped_metrics_suppress_small_slices():
    records = [{"label": 1, "language": "javascript", "cwe_id": "CWE-79"} for _ in range(3)]
    predictions = [1, 0, 1]
    language = grouped_metrics(records, predictions, "language", min_samples=20)
    assert language["javascript"]["status"] == "insufficient_sample_count"
    assert language["javascript"]["f1"] is None
    wide = records * 7
    wide_predictions = predictions * 7
    reported = grouped_metrics(wide, wide_predictions, "language", min_samples=20)
    assert reported["javascript"]["status"] == "reported"
    assert reported["javascript"]["samples"] == 21


def test_live_threshold_artifact_matches_current_lineage():
    binding = resolve_detection_threshold(checkpoint_sha256=None)
    assert binding["artifact_present"] is True
    assert binding["accepted"] is True, binding["errors"]
    assert 0 <= binding["threshold"] <= 1
    assert binding["label_mapping"] == {"0": "secure", "1": "vulnerable"}
