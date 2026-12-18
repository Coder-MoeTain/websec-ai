"""Research-only FROZEN Base+LoRA inference over EvidenceContextPacks.

Gates:
- PHASE76_SMOKE=1  → allow single-pack GPU smoke (default path for proving invocation)
- PHASE76_FULL_GPU=1 → allow multi-pack GPU batch (requires explicit approval)
Without gates, prepare packs/prompts only — no weight load.

Does not modify FROZEN weights, default Model Chat, or default Agent.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from research.evidence_context_v1.pack import EvidenceContextPack
from research.evidence_context_v1.prompt import build_messages, prompt_hash
from research.evidence_context_v1.reasoning_schema import ReasoningOutput, parse_reasoning_output
from research.observation_layer_v1.schemas import utc_now
from research.practical.task_6_23.paths import (
    ADAPTER_FILE,
    BASE,
    EXPECTED_ADAPTER_SHA256,
    FROZEN,
    sha256_file,
    verify_frozen_adapter,
)

GENERATION_CONFIG = {
    "variant": "sft",
    "max_new_tokens": 900,
    "do_sample": False,
    "temperature": None,
    "device_map": "cuda:0",
    "torch_dtype": "bfloat16",
}


@dataclass
class ResourceEstimate:
    gpu_available: bool
    gpu_name: str | None
    memory_total_gb: float | None
    memory_used_gb: float | None
    estimated_model_load_gb: float
    estimated_runtime_sec_per_pack: float
    frozen_base: str
    frozen_adapter: str
    adapter_sha256: str | None
    adapter_sha_ok: bool
    notes: list[str] = field(default_factory=list)


@dataclass
class InferenceRecord:
    context_id: str
    finding_ids: list[str]
    model_name: str
    base_path: str
    adapter_path: str
    adapter_sha256: str
    prompt_sha256: str
    pack_sha256: str
    generation_config: dict[str, Any]
    raw_response: str
    parsed: dict[str, Any]
    started_at: str
    completed_at: str
    research_only: bool = True
    production_model_chat: bool = False
    claims_treated_as_confirmed: bool = False


def smoke_approved() -> bool:
    return os.environ.get("PHASE76_SMOKE", "").strip().lower() in {"1", "true", "yes"}


def full_gpu_approved() -> bool:
    return os.environ.get("PHASE76_FULL_GPU", "").strip().lower() in {"1", "true", "yes"}


def inspect_resources() -> ResourceEstimate:
    notes: list[str] = []
    adapter_sha = None
    ok = False
    try:
        adapter_sha = verify_frozen_adapter()
        ok = True
    except Exception as e:
        notes.append(f"adapter_verify_failed:{e}")
        if ADAPTER_FILE.is_file():
            adapter_sha = sha256_file(ADAPTER_FILE)
            ok = adapter_sha == EXPECTED_ADAPTER_SHA256

    gpu_available = False
    gpu_name = None
    mem_total = None
    mem_used = None
    try:
        import torch

        gpu_available = torch.cuda.is_available()
        if gpu_available:
            gpu_name = torch.cuda.get_device_name(0)
            props = torch.cuda.get_device_properties(0)
            mem_total = round(props.total_memory / 1e9, 2)
            mem_used = round(torch.cuda.memory_allocated() / 1e9, 3)
    except Exception as e:
        notes.append(f"torch_inspect:{e}")

    # Qwen3.5-9B bf16 weights ~18GB + LoRA + KV; H200 has ample headroom
    est = ResourceEstimate(
        gpu_available=gpu_available,
        gpu_name=gpu_name,
        memory_total_gb=mem_total,
        memory_used_gb=mem_used,
        estimated_model_load_gb=22.0,
        estimated_runtime_sec_per_pack=25.0,
        frozen_base=str(BASE),
        frozen_adapter=str(FROZEN),
        adapter_sha256=adapter_sha,
        adapter_sha_ok=ok,
        notes=notes
        + [
            "Full 42-pack GPU batch requires PHASE76_FULL_GPU=1",
            "Single-pack smoke requires PHASE76_SMOKE=1",
        ],
    )
    return est


def run_frozen_on_pack(
    pack: EvidenceContextPack,
    *,
    pack_sha256: str | None = None,
) -> InferenceRecord:
    if not (smoke_approved() or full_gpu_approved()):
        raise RuntimeError(
            "GPU inference blocked: set PHASE76_SMOKE=1 (single) or PHASE76_FULL_GPU=1 (batch)"
        )

    adapter_sha = verify_frozen_adapter()
    messages = build_messages(pack)
    p_hash = prompt_hash(messages)
    pack_sha = pack_sha256 or hashlib.sha256(pack.model_dump_json().encode()).hexdigest()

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
    parsed = parse_reasoning_output(raw)

    return InferenceRecord(
        context_id=pack.context_id,
        finding_ids=list(pack.candidate_finding_ids),
        model_name="FROZEN Qwen3.5-9B+LoRA",
        base_path=str(BASE),
        adapter_path=str(FROZEN),
        adapter_sha256=adapter_sha,
        prompt_sha256=p_hash,
        pack_sha256=pack_sha,
        generation_config=dict(GENERATION_CONFIG),
        raw_response=raw,
        parsed=parsed.model_dump(),
        started_at=started,
        completed_at=completed,
    )


def save_inference_record(record: InferenceRecord, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(record.__dict__, indent=2, ensure_ascii=False, default=str),
        encoding="utf-8",
    )
