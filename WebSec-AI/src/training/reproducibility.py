"""Metadata stored beside a checkpoint. Training does not rewrite the base model."""

from __future__ import annotations

import hashlib
import platform
import sys
from pathlib import Path
from typing import Any

from src.io_utils import sha256_file


def file_hashes(directory: Path) -> dict[str, str]:
    if not directory.is_dir():
        return {}
    hashes = {}
    for path in sorted(directory.iterdir()):
        if path.is_file():
            hashes[path.name] = sha256_file(path)
    return hashes


def peak_memory_bytes(device_name: str) -> dict[str, Any]:
    """Record the peak allocator or process memory that this machine can report."""
    import torch

    result: dict[str, Any] = {"device": device_name}
    if device_name == "cuda" and torch.cuda.is_available():
        result["peak_allocated_bytes"] = int(torch.cuda.max_memory_allocated())
        return result
    if device_name == "mps":
        allocated = getattr(getattr(torch, "mps", None), "current_allocated_memory", None)
        if allocated is not None:
            result["current_allocated_bytes"] = int(allocated())
            result["note"] = "MPS exposes current allocation, not a peak counter, on this PyTorch build."
            return result
    rss = _process_peak_rss_bytes()
    result["peak_rss_bytes"] = rss
    return result


def _process_peak_rss_bytes() -> int | None:
    try:
        import resource

        value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        if sys.platform == "darwin":
            return value
        return value * 1024
    except Exception:
        pass
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = Counters()
        counters.cb = ctypes.sizeof(Counters)
        process = ctypes.windll.kernel32.GetCurrentProcess()
        ok = ctypes.windll.psapi.GetProcessMemoryInfo(process, ctypes.byref(counters), counters.cb)
        if not ok:
            return None
        return int(counters.PeakWorkingSetSize)
    except Exception:
        return None


def build_reproducibility(
    *,
    seed: int,
    config: dict[str, Any],
    tokenizer: Any,
    model: Any,
    base_dir: Path,
    split_manifest: Path | None,
    device_info: dict[str, Any],
    duration_seconds: float,
    optimizer_steps: int,
) -> dict[str, Any]:
    import numpy as np
    import torch

    transformers_version = None
    try:
        import transformers

        transformers_version = transformers.__version__
    except Exception:
        transformers_version = None
    split_sha = sha256_file(split_manifest) if split_manifest and split_manifest.is_file() else None
    config_text = repr(sorted(config.get("training", {}).items()))
    return {
        "seed": seed,
        "python": sys.version,
        "platform": platform.platform(),
        "torch": torch.__version__,
        "numpy": np.__version__,
        "transformers": transformers_version,
        "training_config_sha256": hashlib.sha256(config_text.encode("utf-8")).hexdigest(),
        "split_manifest_sha256": split_sha,
        "base_model_dir": str(base_dir),
        "base_model_files": file_hashes(base_dir),
        "tokenizer": {
            "path": str(base_dir),
            "vocab_size": int(getattr(tokenizer.tokenizer, "vocab_size", 0) or 0),
            "max_length": int(tokenizer.max_length),
            "model_max_length": int(getattr(tokenizer.tokenizer, "model_max_length", 0) or 0),
        },
        "model_config": {
            "repository": config.get("model", {}).get("repository"),
            "dropout": config.get("model", {}).get("dropout"),
            "num_labels": 2,
            "pooling": getattr(model, "pooling", None),
            "hidden_size": int(model.encoder.config.hidden_size),
            "freeze_encoder": bool(config.get("training", {}).get("freeze_encoder", False)),
        },
        "device": device_info,
        "duration_seconds": duration_seconds,
        "peak_memory": peak_memory_bytes(str(device_info.get("device"))),
        "optimizer_steps": optimizer_steps,
        "gradient_accumulation_steps": int(config.get("training", {}).get("gradient_accumulation_steps", 1)),
    }
