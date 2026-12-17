"""Inference for an exact, pinned V2.2 research payload; no live fallback."""

import hashlib
import json
from pathlib import Path
import re

from src.evaluation.codebert_v22_context import POLICIES, combine, evidence, score_batch, segment, strategy
from src.io_utils import sha256_file
from src.model.classifier import build_classifier
from src.model.tokenizer import CodeTokenizer
from src.training.checkpoint_load import architecture_errors

LABELS = {"0": "secure", "1": "vulnerable"}
MODEL_VERSION = "codebert-v2.2"
METHOD = "raw_max_f1_then_mcc_then_highest_threshold"
HEX = re.compile(r"[a-f0-9]{64}")


def _read(path):
    return json.loads(path.read_bytes())


def _beneath(root, relative):
    p = (root / relative).resolve()
    if not p.is_relative_to(root.resolve()) or p == root.resolve():
        raise ValueError("Artifact path outside research package.")
    return p


def tokenizer_files(base):
    names = ("config.json", "merges.txt", "vocab.json", "tokenizer_config.json", "special_tokens_map.json")
    optional = ("tokenizer.json", "added_tokens.json")
    return {f: sha256_file(base / f) for f in (*names, *(name for name in optional if (base / name).exists()))}


def load_bound(path, base, expected, device):
    import torch
    from torch.torch_version import TorchVersion
    from transformers import AutoConfig, AutoModel

    if device not in {"cpu", "cuda"} or (device == "cuda" and not torch.cuda.is_available()):
        raise ValueError("Requested research device is unavailable.")
    files = tokenizer_files(base)
    if files != expected["tokenizer_files"]:
        raise ValueError("Tokenizer or base architecture differs from frozen training evidence.")
    # Do not accept a pickle fallback or an unverified sibling weight file.
    with path.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
        if digest != expected["checkpoint_sha256"]:
            raise ValueError("Checkpoint SHA-256 mismatch.")
        file.seek(0)
        with torch.serialization.safe_globals([TorchVersion]):
            payload = torch.load(file, map_location="cpu", weights_only=True)
    provenance = {
        "job_id": expected["training_job"],
        "epoch": expected["checkpoint_epoch"],
        "dataset_manifest_sha256": expected["training_split_sha256"],
        "training_config_sha256": expected["training_config_sha256"],
        "pooling": "pooler_output", "label_mapping": LABELS,
        "base_repository": "microsoft/codebert-base",
    }
    if any(payload.get(k) != v for k, v in provenance.items()):
        raise ValueError("Checkpoint metadata does not match the recorded training run.")
    config = AutoConfig.from_pretrained(base, local_files_only=True)
    checks = architecture_errors(payload, expected_hidden=config.hidden_size)
    if checks:
        raise ValueError("; ".join(checks))
    backend = CodeTokenizer(str(base), local_files_only=True).tokenizer
    limit = min(int(backend.model_max_length), config.max_position_embeddings - config.pad_token_id - 1)
    model = build_classifier(AutoModel.from_config(config), dropout=0).eval()
    model.load_state_dict(payload["model_state"], strict=True)
    return model.to(device), backend, limit


def validate_registry(root):
    root = root.resolve()
    registry = _read(root / "model_registry.json")
    binding = registry["binding"]
    if registry["status"] != "RESEARCH" or registry["production_eligible"] is not False:
        raise ValueError("Only a research registry is accepted.")
    if binding["model_version"] != MODEL_VERSION or binding["label_mapping"] != LABELS or binding["method"] != METHOD:
        raise ValueError("Registry model version, class mapping or calibration method differs.")
    if (binding["policy"] not in POLICIES or type(binding["size"]) is not int
            or binding["size"] not in (256, 512) or not 0 <= binding["overlap"] < binding["size"] - 2
            or type(binding["top_k"]) is not int or binding["top_k"] < 1):
        raise ValueError("Invalid frozen context policy.")
    if not HEX.fullmatch(binding["checkpoint_sha256"]):
        raise ValueError("Invalid checkpoint identity.")
    threshold = binding["threshold"]
    if type(threshold) not in (int, float) or not 0 <= threshold <= 1:
        raise ValueError("Missing or invalid checkpoint-specific threshold.")
    for k in ("calibration_timestamp", "calibration_dataset_version", "dataset_version"):
        if not isinstance(binding[k], str) or not binding[k]:
            raise ValueError(f"Missing binding field: {k}.")
    calibration = _beneath(root, registry["calibration_file"])
    if (sha256_file(calibration) != registry["calibration_file_sha256"]
            or _read(calibration)["binding"] != binding):
        raise ValueError("Threshold evidence does not match the exact registry binding.")
    here = Path(__file__)
    if (sha256_file(here) != binding["inference_source_sha256"]
            or sha256_file(here.with_name("codebert_v22_context.py")) != binding["context_source_sha256"]):
        raise ValueError("Frozen inference or preprocessing code changed.")
    checkpoint = _beneath(root, registry["checkpoint_file"])
    if not checkpoint.is_relative_to(root / "experiments") or checkpoint.name != "best.pt":
        raise ValueError("Not a research experiment checkpoint.")
    return registry, checkpoint


def predict_source(root, base, source, language, *, source_file=None, device="cpu"):
    registry, checkpoint = validate_registry(root)
    binding = registry["binding"]
    model, tokenizer, limit = load_bound(checkpoint, base, binding, device)
    size = binding["size"]
    if size > limit:
        raise ValueError("Frozen policy exceeds model context support.")
    windows, flags = segment(tokenizer, source, language, size, binding["overlap"], strategy(binding["policy"]))
    if len(windows) > 1024:
        raise ValueError("Too many research windows for one request.")
    scores = score_batch(model, tokenizer, windows, size, device)
    p = combine(windows, scores, binding["policy"], binding["top_k"])
    threshold = binding["threshold"]
    return {
        "model_version": MODEL_VERSION, "checkpoint_sha256": binding["checkpoint_sha256"],
        "advisory_only": True, "confirmed_vulnerability": False, "threshold": threshold,
        "probability": p, "predicted_label": "vulnerable" if p >= threshold else "secure",
        "context_strategy": binding["policy"], "max_sequence_length": size,
        "language": language, "source_file": source_file, **flags, "window_count": len(windows),
        "device": device, "window_scores": evidence(windows, scores),
        "confidence": {"distance_from_threshold": abs(p-threshold),
                       "interpretation": "Score margin, not independent evidence of correctness."},
        "limitations": ["Development-only threshold; unseen-project accuracy is unverified.",
                        "Window scores explain context coverage, not exact defect location or CWE."],
    }
