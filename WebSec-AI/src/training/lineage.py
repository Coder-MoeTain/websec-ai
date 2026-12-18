"""Hashes that bind a checkpoint or threshold to data and configuration.

The training-config digest uses the same canonical text as
``build_reproducibility`` so a checkpoint recorded at training time can be
checked without loading weights.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from src.io_utils import sha256_file
from src.paths import DATA_DIR, ROOT


def training_config_sha256(config: dict[str, Any]) -> str:
    text = repr(sorted((config.get("training") or {}).items()))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def dataset_manifest_sha256() -> str | None:
    path = DATA_DIR / "splits" / "split_manifest.json"
    if not path.is_file():
        return None
    return sha256_file(path)


def validation_split_sha256() -> str | None:
    path = DATA_DIR / "splits" / "validation.jsonl"
    if not path.is_file():
        return None
    return sha256_file(path)


def read_bound_split(name: str, *, manifest_sha256: str) -> tuple[list[dict[str, Any]], str, dict[str, Any]]:
    """Parse the same bytes whose digest is attested by the checkpoint's manifest."""
    split_dir = DATA_DIR / "splits"
    if name not in {"validation", "test"}:
        raise ValueError(f"Unsupported bound split: {name}")
    raw_manifest = (split_dir / "split_manifest.json").read_bytes()
    if hashlib.sha256(raw_manifest).hexdigest() != manifest_sha256:
        raise ValueError("The split manifest differs from the verified checkpoint lineage.")
    manifest = json.loads(raw_manifest)
    entry = (manifest.get("files") or {}).get(name) or {}
    raw_split = (split_dir / f"{name}.jsonl").read_bytes()
    digest = hashlib.sha256(raw_split).hexdigest()
    if digest != entry.get("sha256"):
        raise ValueError(f"{name.capitalize()} split bytes do not match the checkpoint's split manifest.")
    records = [json.loads(line) for line in raw_split.split(b"\n") if line.strip()]
    if not records or len(records) != entry.get("records"):
        raise ValueError(f"{name.capitalize()} split record count does not match the manifest.")
    if any(not isinstance(row, dict) or type(row.get("label")) is not int or row["label"] not in (0, 1)
           or not isinstance(row.get("source_code"), str) for row in records):
        raise ValueError(f"{name.capitalize()} split contains invalid binary classification records.")
    return records, digest, manifest


def tokenizer_file_sha256(base_dir: Path, name: str) -> str | None:
    path = base_dir / name
    if not path.is_file():
        return None
    return sha256_file(path)


def default_checkpoint_path(config: dict[str, Any] | None = None) -> Path:
    training = (config or {}).get("training") or {}
    output = training.get("output_dir") or "models/finetuned/_retired_codebert_vuln"
    path = Path(output)
    if not path.is_absolute():
        path = ROOT / path
    return path / "best.pt"


def checkpoint_training_config(
    config: dict[str, Any], checkpoint: Path | str, checkpoint_sha256: str | None,
) -> dict[str, Any]:
    """Reconstruct a recorded epoch override only for its own checkpoint bytes."""
    if not checkpoint_sha256:
        return config
    path = ROOT / Path(checkpoint)
    try:
        repro = json.loads((path.parent / "reproducibility.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return config
    override = repro.get("epoch_override") if isinstance(repro, dict) else None
    if not isinstance(override, dict):
        return config
    epochs = override.get("epochs")
    hashes = override.get("checkpoint_sha256")
    if type(epochs) is not int or epochs < 1 or not isinstance(hashes, dict):
        return config
    expected_config_sha = repro.get("training_config_sha256")
    bound = hashes.get(path.name) == checkpoint_sha256
    if not bound and path.suffix == ".safetensors":
        try:
            meta = json.loads(path.with_suffix(".safetensors.meta.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return config
        if not isinstance(meta, dict):
            return config
        source_sha = meta.get("source_sha256")
        bound = (isinstance(source_sha, str) and source_sha in hashes.values()
                 and meta.get("safetensors_sha256") == checkpoint_sha256
                 and meta.get("training_config_sha256") == expected_config_sha)
    if not bound:
        return config
    candidate = {**config, "training": {**(config.get("training") or {}), "epochs": epochs}}
    return candidate if training_config_sha256(candidate) == expected_config_sha else config


def threshold_binding_fields(
    *, checkpoint_sha256: str | None, config: dict[str, Any], checkpoint: Path | str | None = None,
) -> dict[str, Any]:
    config = checkpoint_training_config(config, checkpoint or default_checkpoint_path(config), checkpoint_sha256)
    return {
        "checkpoint_sha256": checkpoint_sha256,
        "validation_sha256": validation_split_sha256(),
        "dataset_manifest_sha256": dataset_manifest_sha256(),
        "config_sha256": training_config_sha256(config),
        "split": "validation",
        "label_mapping": {"0": "secure", "1": "vulnerable"},
    }


def resolve_detection_threshold(
    *,
    checkpoint_sha256: str | None,
    config: dict[str, Any] | None = None,
    artifact_path: Path | None = None,
    checkpoint: Path | str | None = None,
) -> dict[str, Any]:
    """Accept a threshold only when it is bound to the current checkpoint, validation split, and config."""
    from src.config import load_config
    from src.paths import REPORTS_DIR
    from src.training.evaluate import _runtime_config

    config = _runtime_config(config or load_config())
    ckpt = ROOT / Path(checkpoint) if checkpoint else default_checkpoint_path(config)
    if checkpoint_sha256 is None:
        if ckpt.is_file():
            from src.training.checkpoint_load import cached_sha256

            checkpoint_sha256 = cached_sha256(ckpt)
    path = artifact_path or (REPORTS_DIR / "selected_threshold.json")
    result: dict[str, Any] = {
        "accepted": False,
        "threshold": None,
        "source": str(path.name),
        "errors": [],
        "artifact_present": path.is_file(),
    }
    if not path.is_file():
        result["errors"].append("threshold_artifact_missing")
        return result
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        result["errors"].append("threshold_artifact_corrupt")
        return result
    if not isinstance(payload, dict) or payload.get("threshold") is None:
        result["errors"].append("threshold_artifact_unbound")
        return result
    expected = threshold_binding_fields(checkpoint_sha256=checkpoint_sha256, config=config, checkpoint=ckpt)
    comparisons = {
        "checkpoint_sha256": "checkpoint_hash_mismatch",
        "validation_sha256": "validation_hash_mismatch",
        "dataset_manifest_sha256": "dataset_manifest_mismatch",
        "config_sha256": "config_hash_mismatch",
    }
    for field, code in comparisons.items():
        recorded = payload.get(field)
        current = expected.get(field)
        if not recorded or not current or str(recorded).lower() != str(current).lower():
            result["errors"].append(code if recorded else "threshold_artifact_unbound")
    label_mapping = payload.get("label_mapping")
    if label_mapping is not None and label_mapping != {"0": "secure", "1": "vulnerable"}:
        result["errors"].append("label_mapping_mismatch")
    # De-duplicate while preserving order.
    deduped: list[str] = []
    for item in result["errors"]:
        if item not in deduped:
            deduped.append(item)
    result["errors"] = deduped
    try:
        value = float(payload["threshold"])
        if isinstance(payload["threshold"], bool) or not 0 <= value <= 1:
            raise ValueError("invalid probability")
        result["threshold"] = value
    except (TypeError, ValueError):
        result["errors"].append("invalid_threshold")
    result["accepted"] = not result["errors"]
    result["name"] = payload.get("name")
    result["criterion"] = payload.get("criterion")
    result["checkpoint_sha256"] = payload.get("checkpoint_sha256")
    result["validation_sha256"] = payload.get("validation_sha256")
    result["dataset_manifest_sha256"] = payload.get("dataset_manifest_sha256")
    result["config_sha256"] = payload.get("config_sha256")
    result["label_mapping"] = payload.get("label_mapping") or {"0": "secure", "1": "vulnerable"}
    result["model_version"] = payload.get("model_version")
    result["input_policy"] = payload.get("input_policy")
    return result
