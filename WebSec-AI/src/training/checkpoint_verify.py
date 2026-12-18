"""Verify fine-tuned checkpoint integrity before evaluation claims.

This module never substitutes another model when verification fails.
SHA-256 is checked before weights are parsed. Legacy pickle loads are refused
outside trusted local model directories.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.io_utils import sha256_file, write_json
from src.paths import REPORTS_DIR, ROOT
from src.training.checkpoint_load import (
    CheckpointRejected,
    architecture_errors,
    cached_sha256,
    is_trusted_checkpoint,
    load_checkpoint_payload,
)
from src.training.evaluate import _runtime_config
from src.training.lineage import checkpoint_training_config, dataset_manifest_sha256, training_config_sha256
from src.web.redact import to_public_path


REQUIRED_PAYLOAD_KEYS = ("model_state",)
TOKENIZER_FILES = ("vocab.json", "merges.txt", "tokenizer_config.json")
OPTIONAL_TOKENIZER_FILES = ("tokenizer.json", "special_tokens_map.json", "added_tokens.json")


def verify_checkpoint(
    checkpoint: Path | str | None = None,
    *,
    expected_sha256: str | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return a structured verification report. status is ok | missing | invalid."""
    config = _runtime_config(config or _load_default_config())
    training = config.get("training") or {}
    output_dir = _resolve_under_root(training.get("output_dir") or "models/finetuned/_retired_codebert_vuln")
    base_dir = _resolve_under_root(training.get("base_model_dir") or "models/base/_retired_codebert_base")
    path = Path(checkpoint) if checkpoint else (output_dir / "best.pt")
    if not path.is_absolute():
        path = ROOT / path

    report: dict[str, Any] = {
        "status": "missing",
        "ok": False,
        "checkpoint": to_public_path(path),
        "errors": [],
        "warnings": [],
        "identity": None,
        "base_model_dir": to_public_path(base_dir),
        "base_model_present": (base_dir / "config.json").is_file(),
        "dataset_manifest_sha256": dataset_manifest_sha256(),
        "training_config_sha256": training_config_sha256(config),
        "label_mapping": {"0": "secure", "1": "vulnerable"},
        "max_sequence_length": int(training.get("max_sequence_length") or 256),
    }

    if not path.is_file():
        report["errors"].append("Checkpoint file is missing.")
        return report

    digest = cached_sha256(path)
    report["sha256"] = digest
    report["size_bytes"] = path.stat().st_size
    report["identity"] = {
        "present": True,
        "path": to_public_path(path),
        "size_bytes": report["size_bytes"],
        "sha256": digest,
    }
    if expected_sha256 and expected_sha256.lower() != digest.lower():
        report["errors"].append(f"SHA-256 mismatch: expected {expected_sha256}, got {digest}")
        report["status"] = "invalid"
        return report
    if not is_trusted_checkpoint(path):
        report["errors"].append("Checkpoint is outside trusted local model directories.")
        report["status"] = "invalid"
        report["trust"] = {"format": "refused", "loader": "not_loaded"}
        return report

    config = checkpoint_training_config(config, path, digest)
    report["training_config_sha256"] = training_config_sha256(config)
    hidden = _lineage_errors(path, base_dir, config, report)
    if report["errors"]:
        report["status"] = "invalid"
        report["ok"] = False
        report["trust"] = {"format": "not_loaded", "loader": "not_loaded", "reason": "lineage_rejected"}
        _persist_report(report)
        return report

    try:
        payload = load_checkpoint_payload(path, expected_sha256=digest)
    except CheckpointRejected as exc:
        report["errors"].extend(exc.errors)
        report["status"] = "invalid"
        return report

    report["trust"] = {
        "format": payload.get("_format"),
        "loader": "safetensors" if payload.get("_format") == "safetensors" else "torch.load after trusted-path check",
        "requirement": "Legacy pickle loads are limited to the local models directory or WEBSEC_TRUSTED_CHECKPOINT_DIRS.",
    }
    for key in REQUIRED_PAYLOAD_KEYS:
        if key not in payload:
            report["errors"].append(f"Missing payload key: {key}")

    if not report["base_model_present"]:
        report["errors"].append("Base model config is missing.")
    missing_tok = [name for name in TOKENIZER_FILES if not (base_dir / name).is_file()]
    if missing_tok:
        report["errors"].append(f"Tokenizer files missing: {missing_tok}")

    model_cfg = payload.get("model_config") or {}
    report["model_config"] = {key: model_cfg.get(key) for key in ("dropout", "num_labels", "pooling", "freeze_encoder", "hidden_size") if key in model_cfg or key in ("num_labels",)}
    report["pooling"] = payload.get("pooling")
    report["epoch"] = payload.get("epoch")
    report["validation_macro_f1"] = payload.get("validation_macro_f1")
    report["job_id"] = payload.get("job_id")
    for field in ("dataset_manifest_sha256", "training_config_sha256"):
        if payload.get(field) is not None and payload[field] != report[field]:
            report["errors"].append(f"Embedded checkpoint {field} does not match verified lineage.")

    report["errors"].extend(architecture_errors(payload, expected_hidden=hidden))
    if report["errors"]:
        report["status"] = "invalid"
        report["ok"] = False
    else:
        report["status"] = "ok"
        report["ok"] = True

    _persist_report(report)
    return report


def _persist_report(report: dict[str, Any]) -> None:
    out = REPORTS_DIR / "quality_assurance" / "checkpoint_verification.json"
    write_json(out, report)
    report["report_path"] = to_public_path(out)


def assert_checkpoint_usable(report: dict[str, Any]) -> None:
    if not report.get("ok"):
        errors = "; ".join(report.get("errors") or ["checkpoint verification failed"])
        raise FileNotFoundError(errors)


def _load_default_config() -> dict[str, Any]:
    from src.config import load_config

    return load_config()


def _resolve_under_root(value: str | Path) -> Path:
    path = Path(value)
    if path.is_absolute():
        return path
    return ROOT / path


def _lineage_errors(path: Path, base_dir: Path, config: dict[str, Any], report: dict[str, Any]) -> int | None:
    repro_path = path.parent / "reproducibility.json"
    hidden: int | None = None
    if not repro_path.is_file():
        report["errors"].append("Checkpoint is not bound to training configuration and dataset manifest.")
        return hidden
    try:
        repro = json.loads(repro_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        report["errors"].append("reproducibility.json is corrupt.")
        return hidden
    report["reproducibility_present"] = True
    trained_manifest = repro.get("split_manifest_sha256")
    current_manifest = report.get("dataset_manifest_sha256")
    report["split_manifest_sha256_training"] = trained_manifest
    if not trained_manifest or not current_manifest or trained_manifest != current_manifest:
        report["errors"].append("Dataset manifest hash does not match the checkpoint binding.")
    trained_config = repro.get("training_config_sha256")
    if not trained_config or trained_config != report.get("training_config_sha256"):
        report["errors"].append("Training configuration hash does not match the checkpoint binding.")
    base_files = repro.get("base_model_files") or {}
    report["base_input_sha256"] = {}
    for name in ("config.json", *TOKENIZER_FILES, *OPTIONAL_TOKENIZER_FILES):
        expected = base_files.get(name)
        current = sha256_file(base_dir / name) if (base_dir / name).is_file() else None
        if name in OPTIONAL_TOKENIZER_FILES and not expected and not current:
            continue
        if not expected or not current or expected != current:
            report["errors"].append(f"Base model input identity mismatch for {name}.")
        else:
            report["base_input_sha256"][name] = current
    model_config = repro.get("model_config") or {}
    if model_config.get("num_labels") is not None and int(model_config["num_labels"]) != 2:
        report["errors"].append(f"Bound model_config.num_labels={model_config.get('num_labels')} expected 2.")
    if model_config.get("hidden_size") is not None:
        hidden = int(model_config["hidden_size"])
    repository = model_config.get("repository")
    if repository and (config.get("model") or {}).get("repository") not in {None, repository}:
        report["errors"].append("Checkpoint base-model repository does not match the active configuration.")
    return hidden
