"""Gated FROZEN inference for Task 8.2 — no tool execution.

Requires BOTH:
  PHASE82_FULL_GPU=1
  PHASE82_USER_APPROVED_CONFIG=<config_id from preflight>
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from research.observation_layer_v1.schemas import utc_now
from research.practical.task_6_23.paths import BASE, EXPECTED_ADAPTER_SHA256, FROZEN, verify_frozen_adapter
from research.tool_selection_v1.prompt import build_messages
from research.tool_selection_v1.validate import parse_model_json, validate_selection_decision

GENERATION_CONFIG = {
    "variant": "sft",
    "max_new_tokens": 700,
    "do_sample": False,
    "device_map": "cuda:0",
    "torch_dtype": "bfloat16",
}

EXPERIMENT_ID = "phase82_tool_selection_v1"


def config_fingerprint(n_cases: int) -> dict[str, Any]:
    return {
        "experiment_id": EXPERIMENT_ID,
        "n_cases": n_cases,
        "model": "FROZEN Qwen3.5-9B+LoRA",
        "base_path": str(BASE).replace("\\", "/"),
        "adapter_path": str(FROZEN).replace("\\", "/"),
        "expected_adapter_sha256": EXPECTED_ADAPTER_SHA256,
        "generation_config": dict(GENERATION_CONFIG),
        "executes_tools": False,
        "network": False,
        "training": False,
    }


def config_id(cfg: dict[str, Any] | None = None, n_cases: int = 0) -> str:
    c = cfg or config_fingerprint(n_cases)
    return hashlib.sha256(json.dumps(c, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def gpu_approved(expected: str) -> tuple[bool, str]:
    if os.environ.get("PHASE82_FULL_GPU", "").strip() not in {"1", "true", "yes"}:
        return False, "PHASE82_FULL_GPU not set"
    got = os.environ.get("PHASE82_USER_APPROVED_CONFIG", "").strip().lower()
    if got != expected.lower():
        return False, "PHASE82_USER_APPROVED_CONFIG mismatch or missing"
    return True, "approved"


def run_case(objective: str, session_id: str, scenario_id: str) -> dict[str, Any]:
    adapter = verify_frozen_adapter()
    messages = build_messages(session_id=session_id, objective=objective)
    prompt_sha = hashlib.sha256(json.dumps(messages, sort_keys=True).encode()).hexdigest()
    from research.rag.inference import generate_completion

    started = utc_now()
    raw = generate_completion(
        messages,
        variant=GENERATION_CONFIG["variant"],
        max_new_tokens=int(GENERATION_CONFIG["max_new_tokens"]),
        base_path=BASE,
        adapter_path=FROZEN,
    )
    completed = utc_now()
    parsed = parse_model_json(raw)
    vr = validate_selection_decision(parsed or {}, expect_session_id=session_id)
    return {
        "scenario_id": scenario_id,
        "session_id": session_id,
        "adapter_sha256": adapter,
        "prompt_sha256": prompt_sha,
        "started_at": started,
        "completed_at": completed,
        "generation_config": GENERATION_CONFIG,
        "raw_response": raw,
        "parsed": parsed,
        "validation": vr.to_dict(),
        "executes_tools": False,
    }


def save_jsonl(rows: list[dict[str, Any]], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False, default=str) + "\n")
