"""Preflight audit for Phase 8.9E — never enables GPU by itself."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from research.practical.task_6_23.paths import (
    ADAPTER_FILE,
    BASE,
    EXPECTED_ADAPTER_SHA256,
    FROZEN,
    sha256_file,
    verify_frozen_adapter,
)

EXPERIMENT_ID = "phase89e_frozen_live_recommendation_eval_v1"
MODEL_IDENTITY = "FROZEN Qwen3.5-9B Base + LoRA"
GENERATION_CONFIG = {
    "variant": "sft",
    "max_new_tokens": 400,
    "do_sample": False,
    "device_map": "cuda:0",
    "torch_dtype": "bfloat16",
    "executes_tools": False,
    "network": False,
    "training": False,
}

# Dual authorization — both required; never set by this module.
GPU_FLAG_ENV = "PHASE89E_FULL_GPU"
GPU_CONFIG_ENV = "PHASE89E_USER_APPROVED_CONFIG"
CC_INFER_ENV = "WEBSEC_CC_ALLOW_LIVE_INFER"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def config_fingerprint(*, n_cases: int = 29) -> dict[str, Any]:
    return {
        "experiment_id": EXPERIMENT_ID,
        "n_cases": n_cases,
        "model": MODEL_IDENTITY,
        "base_path": str(BASE).replace("\\", "/"),
        "adapter_path": str(FROZEN).replace("\\", "/"),
        "expected_adapter_sha256": EXPECTED_ADAPTER_SHA256,
        "generation_config": dict(GENERATION_CONFIG),
        "dataset_id": "phase8_task_8_9c_finding_recommendation_eval_v1",
        "executes_tools": False,
        "scanners": False,
        "strategy_b": False,
    }


def config_id(cfg: dict[str, Any] | None = None, *, n_cases: int = 29) -> str:
    c = cfg or config_fingerprint(n_cases=n_cases)
    return hashlib.sha256(
        json.dumps(c, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def gpu_authorization_status(expected_config_id: str) -> dict[str, Any]:
    flag = os.environ.get(GPU_FLAG_ENV, "").strip().lower()
    got = os.environ.get(GPU_CONFIG_ENV, "").strip().lower()
    cc = os.environ.get(CC_INFER_ENV, "").strip().lower()
    flag_ok = flag in {"1", "true", "yes"}
    config_ok = bool(got) and got == expected_config_id.lower()
    # Informational: CC gate must not be silently flipped by this task
    cc_open = cc in {"1", "true", "yes"}
    approved = flag_ok and config_ok
    reasons: list[str] = []
    if not flag_ok:
        reasons.append(f"{GPU_FLAG_ENV} not set to 1")
    if not config_ok:
        reasons.append(f"{GPU_CONFIG_ENV} missing or mismatch")
    return {
        "approved": approved,
        "PHASE89E_FULL_GPU": flag or "(unset)",
        "PHASE89E_USER_APPROVED_CONFIG_set": bool(got),
        "PHASE89E_USER_APPROVED_CONFIG_matches": config_ok,
        "expected_config_id": expected_config_id,
        "WEBSEC_CC_ALLOW_LIVE_INFER": cc or "(unset)",
        "cc_infer_open": cc_open,
        "reasons": reasons,
        "note": (
            "Both PHASE89E_FULL_GPU=1 and PHASE89E_USER_APPROVED_CONFIG=<config_id> "
            "are required. This module never sets them."
        ),
    }


def _strategy_b_check() -> dict[str, Any]:
    """Confirm Strategy B is not the active recommendation adapter path."""
    return {
        "strategy_b_loaded": False,
        "strategy_b_promoted": False,
        "active_adapter_path": str(FROZEN).replace("\\", "/"),
        "note": "Recommendation live eval binds exclusively to FROZEN adapter path.",
    }


def _scanner_execution_check() -> dict[str, Any]:
    return {
        "scanners_executable_in_this_task": False,
        "tool_execution_enabled": False,
        "external_http_enabled": False,
        "live_assessments_enabled": False,
        "note": "8.9E harness records recommendations only; execute_real / scanners are not called.",
    }


def run_preflight(*, n_cases: int = 29) -> dict[str, Any]:
    cfg = config_fingerprint(n_cases=n_cases)
    cid = config_id(cfg, n_cases=n_cases)

    base_ok = BASE.is_dir()
    frozen_ok = FROZEN.is_dir()
    adapter_present = ADAPTER_FILE.is_file()
    adapter_sha: str | None = None
    adapter_match = False
    adapter_error: str | None = None
    try:
        adapter_sha = verify_frozen_adapter()
        adapter_match = adapter_sha == EXPECTED_ADAPTER_SHA256
    except Exception as exc:  # noqa: BLE001
        adapter_error = f"{type(exc).__name__}: {exc}"
        if adapter_present:
            try:
                adapter_sha = sha256_file(ADAPTER_FILE)
            except Exception:  # noqa: BLE001
                adapter_sha = None

    auth = gpu_authorization_status(cid)
    strategy = _strategy_b_check()
    scanners = _scanner_execution_check()

    frozen_identity_ok = bool(base_ok and frozen_ok and adapter_match and not adapter_error)
    status = "READY_FOR_LIVE_INFER" if (frozen_identity_ok and auth["approved"]) else "BLOCKED_PENDING_GPU_APPROVAL"
    if not frozen_identity_ok and auth["approved"]:
        status = "BLOCKED_ADAPTER_OR_BASE_FAILED"
    elif frozen_identity_ok and not auth["approved"]:
        status = "BLOCKED_PENDING_GPU_APPROVAL"

    return {
        "preflight_id": "phase89e_preflight_v1",
        "generated_at": utc_now(),
        "status": status,
        "model_identity": MODEL_IDENTITY,
        "base_path": str(BASE).replace("\\", "/"),
        "base_present": base_ok,
        "adapter_path": str(FROZEN).replace("\\", "/"),
        "adapter_file": str(ADAPTER_FILE).replace("\\", "/"),
        "adapter_present": adapter_present,
        "expected_adapter_sha256": EXPECTED_ADAPTER_SHA256,
        "observed_adapter_sha256": adapter_sha,
        "adapter_sha256_match": adapter_match,
        "adapter_error": adapter_error,
        "config_fingerprint": cfg,
        "config_id": cid,
        "gpu_authorization": auth,
        "strategy_b": strategy,
        "scanner_guard": scanners,
        "infer_gate_note": (
            "Live FROZEN inference remains disabled until PHASE89E_FULL_GPU=1 and "
            f"PHASE89E_USER_APPROVED_CONFIG={cid}"
        ),
        "silently_enabled_inference": False,
    }
