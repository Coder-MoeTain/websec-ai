"""Shared paths and FROZEN anchors for Task 6.23 (research prototype)."""
from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / "models" / "qwen35" / "Qwen3.5-9B-Base"
# Canonical on-disk name uses lowercase "h200" (user alias H200 refers to same tree).
FROZEN = ROOT / "models" / "finetuned" / "qwen35-9b-combined-sft-h200-FROZEN-ckpt1000"
ADAPTER_FILE = FROZEN / "adapter_model.safetensors"
EXPECTED_ADAPTER_SHA256 = "51aec887b9812e5b5b43f0578a839405ca29980c8b84f78bce9245d3a22b7ace"
REPORT_DIR = ROOT / "datasets" / "reports" / "practical_validation" / "task_6_23"
EVAL_DIR = ROOT / "datasets" / "evaluation" / "practical_validation_v1"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_frozen_adapter() -> str:
    if not BASE.is_dir():
        raise FileNotFoundError(f"Base model missing: {BASE}")
    if not ADAPTER_FILE.is_file():
        raise FileNotFoundError(f"FROZEN adapter missing: {ADAPTER_FILE}")
    digest = sha256_file(ADAPTER_FILE)
    if digest != EXPECTED_ADAPTER_SHA256:
        raise RuntimeError(f"FROZEN adapter hash mismatch: {digest}")
    return digest
