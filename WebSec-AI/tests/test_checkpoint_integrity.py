"""Checkpoint hash, architecture, trust, and packaging tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import torch
from safetensors.torch import save_file

from src.io_utils import sha256_file
from src.packaging.checkpoint_export import build_checkpoint_manifest, import_checkpoint_package
from src.training.checkpoint_load import CheckpointRejected, clear_checkpoint_cache, load_checkpoint_payload
from src.training.checkpoint_verify import verify_checkpoint
from src.training.lineage import resolve_detection_threshold, threshold_binding_fields, training_config_sha256


def _base_and_config(tmp_path: Path) -> tuple[Path, dict]:
    base = tmp_path / "base"
    base.mkdir()
    for name in ("config.json", "vocab.json", "merges.txt", "tokenizer_config.json"):
        (base / name).write_text("{}", encoding="utf-8")
    config = {
        "model": {"repository": "test/model", "dropout": 0.0},
        "training": {
            "output_dir": "models/out",
            "base_model_dir": str(base),
            "max_sequence_length": 32,
            "seed": 1,
        },
    }
    return base, config


def _bind(tmp_path: Path, base: Path, config: dict, *, hidden: int = 4) -> None:
    files = {name: sha256_file(base / name) for name in ("config.json", "vocab.json", "merges.txt", "tokenizer_config.json")}
    (tmp_path / "reproducibility.json").write_text(
        json.dumps(
            {
                "split_manifest_sha256": "manifest-hash",
                "training_config_sha256": training_config_sha256(config),
                "base_model_files": files,
                "model_config": {"num_labels": 2, "hidden_size": hidden, "repository": "test/model"},
            }
        ),
        encoding="utf-8",
    )


def _patch_manifest(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr("src.training.checkpoint_verify.dataset_manifest_sha256", lambda: "manifest-hash")
    monkeypatch.setattr("src.training.checkpoint_verify.REPORTS_DIR", tmp_path / "reports")
    monkeypatch.setattr("src.training.checkpoint_verify._runtime_config", lambda config=None: config or {"training": {}, "model": {}})
    monkeypatch.setenv("WEBSEC_TRUSTED_CHECKPOINT_DIRS", str(tmp_path))
    clear_checkpoint_cache()


def test_sha256_mismatch_does_not_load_pickle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    ckpt = tmp_path / "best.pt"
    ckpt.write_bytes(b"not-a-checkpoint")
    _patch_manifest(monkeypatch, tmp_path)

    def fail_load(*_args, **_kwargs):
        raise AssertionError("pickle load was attempted before the hash check")

    monkeypatch.setattr(torch, "load", fail_load)
    report = verify_checkpoint(ckpt, expected_sha256="deadbeef", config={"training": {"output_dir": ".", "base_model_dir": "base", "max_sequence_length": 32}, "model": {}})
    assert report["ok"] is False
    assert report["status"] == "invalid"
    assert any("SHA-256 mismatch" in error for error in report["errors"])


def test_untrusted_pickle_is_refused_without_loading(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    ckpt = tmp_path / "outside" / "best.pt"
    ckpt.parent.mkdir()
    torch.save({"model_state": {"classifier.weight": torch.zeros(2, 4), "classifier.bias": torch.zeros(2)}}, ckpt)
    monkeypatch.delenv("WEBSEC_TRUSTED_CHECKPOINT_DIRS", raising=False)
    monkeypatch.setattr("src.training.checkpoint_verify.ROOT", tmp_path / "project")
    monkeypatch.setattr("src.training.checkpoint_load.ROOT", tmp_path / "project")
    clear_checkpoint_cache()

    def fail_load(*_args, **_kwargs):
        raise AssertionError("untrusted pickle was loaded")

    monkeypatch.setattr(torch, "load", fail_load)
    report = verify_checkpoint(
        ckpt,
        config={"training": {"output_dir": "out", "base_model_dir": "base", "max_sequence_length": 8}, "model": {}},
    )
    assert report["ok"] is False
    assert any("trusted" in error for error in report["errors"])


def test_incompatible_head_is_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    base, config = _base_and_config(tmp_path)
    _bind(tmp_path, base, config, hidden=4)
    ckpt = tmp_path / "best.pt"
    torch.save(
        {
            "model_state": {"classifier.weight": torch.zeros(3, 4), "classifier.bias": torch.zeros(3)},
            "model_config": {"num_labels": 3, "hidden_size": 4},
            "label_mapping": {"0": "secure", "1": "vulnerable"},
        },
        ckpt,
    )
    _patch_manifest(monkeypatch, tmp_path)
    report = verify_checkpoint(ckpt, config=config)
    assert report["ok"] is False
    assert any("out_features" in error or "num_labels" in error for error in report["errors"])


def test_base_config_change_prevents_weight_loading(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    base, config = _base_and_config(tmp_path)
    _bind(tmp_path, base, config)
    (base / "config.json").write_text('{"hidden_size": 5}', encoding="utf-8")
    ckpt = tmp_path / "best.pt"
    ckpt.write_bytes(b"fixture")
    _patch_manifest(monkeypatch, tmp_path)
    monkeypatch.setattr(torch, "load", lambda *_a, **_kw: pytest.fail("Weight loading must not run."))
    report = verify_checkpoint(ckpt, config=config)
    assert not report["ok"]
    assert "Base model input identity mismatch for config.json." in report["errors"]


def test_epoch_override_is_reused_only_for_bound_checkpoint(tmp_path, monkeypatch):
    base, config = _base_and_config(tmp_path)
    config["training"]["epochs"] = 3
    effective = {**config, "training": {**config["training"], "epochs": 4}}
    digest_config = training_config_sha256(effective)
    checkpoint = tmp_path / "best.pt"
    torch.save({
        "model_state": {"classifier.weight": torch.zeros(2, 4), "classifier.bias": torch.zeros(2)},
        "model_config": {"num_labels": 2, "hidden_size": 4},
        "label_mapping": {"0": "secure", "1": "vulnerable"},
        "training_config_sha256": digest_config,
    }, checkpoint)
    sha = sha256_file(checkpoint)
    _bind(tmp_path, base, effective)
    sidecar = tmp_path / "reproducibility.json"
    repro = json.loads(sidecar.read_text(encoding="utf-8"))
    repro["epoch_override"] = {"epochs": 4, "checkpoint_sha256": {checkpoint.name: sha}}
    sidecar.write_text(json.dumps(repro), encoding="utf-8")
    _patch_manifest(monkeypatch, tmp_path)
    monkeypatch.setattr("src.training.lineage.dataset_manifest_sha256", lambda: "manifest-hash")
    monkeypatch.setattr("src.training.lineage.validation_split_sha256", lambda: "validation-hash")
    monkeypatch.setattr("src.training.evaluate._runtime_config", lambda config: config)

    report = verify_checkpoint(checkpoint, config=config)
    assert report["ok"], report["errors"]
    assert report["training_config_sha256"] == digest_config
    assert config["training"]["epochs"] == 3
    fields = threshold_binding_fields(checkpoint_sha256=sha, config=config, checkpoint=checkpoint)
    assert fields["config_sha256"] == digest_config
    selected = tmp_path / "selected.json"
    selected.write_text(json.dumps({**fields, "threshold": 0.45}), encoding="utf-8")
    assert resolve_detection_threshold(
        checkpoint_sha256=sha, config=config, checkpoint=checkpoint, artifact_path=selected,
    )["accepted"]

    safe = tmp_path / "model.safetensors"
    save_file({"classifier.weight": torch.zeros(2, 4), "classifier.bias": torch.zeros(2)}, safe)
    safe.with_suffix(".safetensors.meta.json").write_text(json.dumps({
        "format": "safetensors", "source_sha256": sha, "safetensors_sha256": sha256_file(safe),
        "training_config_sha256": digest_config, "model_config": {"num_labels": 2, "hidden_size": 4},
    }), encoding="utf-8")
    assert verify_checkpoint(safe, config=config)["ok"]

    repro["epoch_override"]["checkpoint_sha256"][checkpoint.name] = "bad-digest"
    sidecar.write_text(json.dumps(repro), encoding="utf-8")
    rejected = verify_checkpoint(checkpoint, config=config)
    assert not rejected["ok"]
    assert "Training configuration hash does not match the checkpoint binding." in rejected["errors"]
    assert "config_hash_mismatch" in resolve_detection_threshold(
        checkpoint_sha256=sha, config=config, checkpoint=checkpoint, artifact_path=selected,
    )["errors"]


def test_safetensors_roundtrip_and_manifest_honesty(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    base, config = _base_and_config(tmp_path)
    _bind(tmp_path, base, config, hidden=4)
    tensors = {"classifier.weight": torch.zeros(2, 4), "classifier.bias": torch.zeros(2)}
    weights = tmp_path / "model.safetensors"
    save_file(tensors, weights)
    meta = {
        "format": "safetensors",
        "model_config": {"num_labels": 2, "hidden_size": 4},
        "label_mapping": {"0": "secure", "1": "vulnerable"},
        "source_sha256": sha256_file(weights),
    }
    weights.with_suffix(".safetensors.meta.json").write_text(json.dumps(meta), encoding="utf-8")
    _patch_manifest(monkeypatch, tmp_path)
    report = verify_checkpoint(weights, config=config)
    assert report["ok"] is True, report["errors"]
    assert report["trust"]["format"] == "safetensors"
    loaded = load_checkpoint_payload(weights)
    assert tuple(loaded["model_state"]["classifier.weight"].shape) == (2, 4)

    package = tmp_path / "package"
    monkeypatch.setattr("src.packaging.checkpoint_export.REPORTS_DIR", tmp_path / "reports")
    monkeypatch.setattr(
        "src.packaging.checkpoint_export.verify_checkpoint",
        lambda *_args, **_kwargs: {"ok": True, "sha256": sha256_file(weights), "status": "ok", "errors": []},
    )
    # The pt exporter copies a verified file. Use the safetensors bytes as the source file.
    manifest = build_checkpoint_manifest(weights, include_weights=False, destination=package)
    assert manifest["weights_included_in_package"] is False
    assert not (package / "best.pt").exists()
    assert "NOT included" in manifest["claim"]
    imported = import_checkpoint_package(package)
    assert imported["loaded"] is False
    assert imported["weights_included_in_package"] is False

    claimed = package / "claimed"
    claimed.mkdir()
    (claimed / "CHECKPOINT_MANIFEST.json").write_text(
        json.dumps({"weights_included_in_package": True, "sha256": "missing"}),
        encoding="utf-8",
    )
    with pytest.raises(FileNotFoundError):
        import_checkpoint_package(claimed)

    copied = build_checkpoint_manifest(weights, include_weights=True, destination=package / "with-weights")
    assert copied["weights_included_in_package"] is True
    assert (package / "with-weights" / "best.pt").is_file()
    assert (package / "with-weights" / "best.pt").stat().st_size == weights.stat().st_size
    imported_weights = import_checkpoint_package(package / "with-weights")
    assert imported_weights["loaded"] is True
    assert imported_weights["sha256"] == sha256_file(weights)


def test_inference_refuses_missing_checkpoint():
    from src.model.inference import load_for_inference

    with pytest.raises(CheckpointRejected):
        load_for_inference("models/base/_retired_codebert_base", "cpu", checkpoint=None)
