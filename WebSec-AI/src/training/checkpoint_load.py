"""Load fine-tuned checkpoints only after hashing and a trust check.

Legacy pickle loads run solely for files under the local models directory or an
explicit trusted-directory list. Safetensors is the preferred weight format when
a sibling file is bound to the same source digest.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from src.io_utils import sha256_file
from src.paths import ROOT


class CheckpointRejected(Exception):
    def __init__(self, errors: list[str], *, code: str = "rejected") -> None:
        self.errors = list(errors)
        self.code = code
        super().__init__("; ".join(self.errors) or code)


_SHA_CACHE: dict[str, tuple[float, int, str]] = {}
_PAYLOAD_CACHE: dict[str, dict[str, Any]] = {}


def trusted_roots() -> list[Path]:
    roots = [(ROOT / "models").resolve()]
    extra = os.environ.get("WEBSEC_TRUSTED_CHECKPOINT_DIRS", "")
    for part in extra.split(os.pathsep):
        text = part.strip()
        if text:
            roots.append(Path(text).resolve())
    return roots


def is_trusted_checkpoint(path: Path) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        return False
    for root in trusted_roots():
        try:
            resolved.relative_to(root)
        except ValueError:
            continue
        else:
            return True
    return False


def cached_sha256(path: Path) -> str:
    stat = path.stat()
    key = str(path.resolve())
    cached = _SHA_CACHE.get(key)
    if cached and cached[0] == stat.st_mtime and cached[1] == int(stat.st_size):
        return cached[2]
    digest = sha256_file(path)
    _SHA_CACHE[key] = (stat.st_mtime, int(stat.st_size), digest)
    return digest


def get_cached_payload(sha256: str) -> dict[str, Any] | None:
    payload = _PAYLOAD_CACHE.get(sha256)
    return payload


def load_checkpoint_payload(path: Path | str, *, expected_sha256: str | None = None) -> dict[str, Any]:
    """Hash the file, refuse untrusted paths, then load weights.

    SHA-256 is computed before any pickle or safetensors parse. A digest mismatch
    returns without loading.
    """
    file_path = Path(path)
    if not file_path.is_file():
        raise CheckpointRejected(["Checkpoint file is missing."], code="missing")
    digest = cached_sha256(file_path)
    if expected_sha256 and expected_sha256.lower() != digest.lower():
        raise CheckpointRejected(
            [f"SHA-256 mismatch: expected {expected_sha256}, got {digest}"],
            code="hash_mismatch",
        )
    cached = _PAYLOAD_CACHE.get(digest)
    if cached is not None:
        return cached
    if not is_trusted_checkpoint(file_path):
        raise CheckpointRejected(
            ["Checkpoint is outside trusted local model directories."],
            code="untrusted",
        )
    payload = _read_trusted(file_path, digest)
    payload["_sha256"] = digest
    _PAYLOAD_CACHE[digest] = payload
    return payload


def _read_trusted(path: Path, digest: str) -> dict[str, Any]:
    if path.suffix == ".safetensors":
        return _read_safetensors(path, digest)
    sibling = path.parent / "model.safetensors"
    meta_path = sibling.with_suffix(".safetensors.meta.json")
    if sibling.is_file() and meta_path.is_file() and is_trusted_checkpoint(sibling):
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            meta = {}
        if str(meta.get("source_sha256") or "").lower() == digest.lower():
            loaded = _read_safetensors(sibling, cached_sha256(sibling), meta=meta)
            loaded["_source_sha256"] = digest
            loaded["_format"] = "safetensors"
            return loaded
    return _read_pickle(path, digest)


def _read_pickle(path: Path, digest: str) -> dict[str, Any]:
    import torch

    payload = torch.load(path, map_location="cpu", weights_only=False)
    if not isinstance(payload, dict):
        raise CheckpointRejected(["Legacy checkpoint payload is not a mapping."], code="invalid_payload")
    if "model_state" not in payload and "state_dict" not in payload:
        raise CheckpointRejected(["Legacy checkpoint payload is missing model weights."], code="invalid_payload")
    if "model_state" not in payload:
        payload = dict(payload)
        payload["model_state"] = payload["state_dict"]
    payload["_format"] = "pytorch_pickle_legacy"
    payload["_sha256"] = digest
    return payload


def _read_safetensors(path: Path, digest: str, meta: dict[str, Any] | None = None) -> dict[str, Any]:
    from safetensors.torch import load_file

    if meta is None:
        meta_path = path.with_suffix(".safetensors.meta.json")
        if meta_path.is_file():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise CheckpointRejected(["Safetensors metadata is corrupt."], code="invalid_metadata") from exc
        else:
            meta = {}
    state = load_file(str(path))
    return {
        "model_state": state,
        "model_config": meta.get("model_config") or {},
        "pooling": meta.get("pooling"),
        "epoch": meta.get("epoch"),
        "validation_macro_f1": meta.get("validation_macro_f1"),
        "job_id": meta.get("job_id"),
        "tokenizer_files_sha256": meta.get("tokenizer_files_sha256"),
        "dataset_manifest_sha256": meta.get("dataset_manifest_sha256"),
        "training_config_sha256": meta.get("training_config_sha256"),
        "label_mapping": meta.get("label_mapping") or {"0": "secure", "1": "vulnerable"},
        "_format": "safetensors",
        "_sha256": digest,
        "_weights_sha256": digest,
    }


def architecture_errors(payload: dict[str, Any], *, expected_hidden: int | None = None) -> list[str]:
    errors: list[str] = []
    state = payload.get("model_state") or {}
    if not isinstance(state, dict) or not state:
        return ["Checkpoint model_state is empty."]
    config = payload.get("model_config") or {}
    num_labels = config.get("num_labels")
    if num_labels is not None and int(num_labels) != 2:
        errors.append(f"model_config.num_labels={num_labels} expected 2.")
    head_shape: tuple[int, ...] | None = None
    for key, tensor in state.items():
        key_s = str(key)
        if key_s.endswith("classifier.weight") or key_s.endswith("classifier.out_proj.weight") or key_s.endswith("score.weight"):
            head_shape = tuple(int(dim) for dim in getattr(tensor, "shape", ()) or ())
            break
    if head_shape is None:
        errors.append("Classification head weight was not found.")
    else:
        if not head_shape or head_shape[0] != 2:
            errors.append(f"Classification head out_features={head_shape[0] if head_shape else None} expected 2.")
        hidden = expected_hidden if expected_hidden is not None else config.get("hidden_size")
        if hidden is not None and len(head_shape) > 1 and int(head_shape[1]) != int(hidden):
            errors.append(f"Classification head in_features={head_shape[1]} expected {hidden}.")
    mapping = payload.get("label_mapping")
    if mapping is not None and mapping != {"0": "secure", "1": "vulnerable"}:
        errors.append("Checkpoint label mapping is not {0: secure, 1: vulnerable}.")
    return errors


def clear_checkpoint_cache() -> None:
    _SHA_CACHE.clear()
    _PAYLOAD_CACHE.clear()
