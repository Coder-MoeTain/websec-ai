"""Localhost-only WebSec-AI interactive research prototype (Tasks 6.23 / 6.24 / 6.25).

Live chat uses the Strategy E checkpoint-20 adapter after sealed gates passed.
FROZEN weights remain the research/eval default and the rollback adapter.

Interactive profiles + SSE streaming + relevance-aware RAG (chat only).
Research/eval prompts and CyberRetriever ranking unchanged for eval paths.
Binds 127.0.0.1 only. Process-local CUDA_VISIBLE_DEVICES only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from research.practical.task_6_23.interactive_prompting import (  # noqa: E402
    DEFAULT_INTERACTIVE_PROFILE,
    INTERACTIVE_PROFILES,
    build_interactive_messages,
    resolve_profile,
)
from research.practical.task_6_23.paths import (  # noqa: E402
    BASE,
    CHAT_ADAPTER,
    CHAT_MODEL_NAME,
    REPORT_DIR,
    verify_chat_adapter,
    verify_frozen_adapter,
)

STATIC = Path(__file__).resolve().parent / "static"

_lock = threading.Lock()
_gen_lock = threading.Lock()
_state: dict[str, Any] = {
    "loaded": False,
    "loading": False,
    "error": None,
    "adapter_sha256": None,
    "gpu": None,
    "load_time_s": None,
    "model_name": CHAT_MODEL_NAME,
    "interactive_default_profile": DEFAULT_INTERACTIVE_PROFILE,
    "interactive_profiles": {k: v["max_new_tokens"] for k, v in INTERACTIVE_PROFILES.items()},
}
_jobs: dict[str, dict[str, Any]] = {}
_jobs_lock = threading.Lock()


class ChatBody(BaseModel):
    message: str = Field(..., min_length=1, max_length=20_000)
    history: list[dict[str, str]] = Field(default_factory=list)
    enable_rag: bool = False
    profile: str = Field(default=DEFAULT_INTERACTIVE_PROFILE)
    # Optional override; if omitted, profile mapping is used. Research eval must not rely on this path.
    max_new_tokens: int | None = Field(default=None, ge=32, le=1024)


class ProfileChatBody(ChatBody):
    profile_instrumentation: bool = True


class WorkflowBody(BaseModel):
    question: str = Field(..., min_length=1, max_length=20_000)
    synthetic_logs: str | None = Field(default=None, max_length=50_000)
    enable_rag: bool = True
    enable_agent: bool = True


class CancelBody(BaseModel):
    job_id: str = Field(..., min_length=8, max_length=64)


def _ensure_model() -> None:
    with _lock:
        if _state["loaded"]:
            return
        if _state["loading"]:
            raise HTTPException(status_code=503, detail={"error": "model_loading", "message": "Model is loading."})
        _state["loading"] = True
        _state["error"] = None
    try:
        verify_frozen_adapter()
        sha = verify_chat_adapter()
        from research.rag.inference import load_model

        t0 = time.perf_counter()
        load_model(variant="sft", base_path=BASE, adapter_path=CHAT_ADAPTER, device_map="cuda:0")
        load_s = time.perf_counter() - t0
        with _lock:
            _state.update(
                {
                    "loaded": True,
                    "loading": False,
                    "adapter_sha256": sha,
                    "load_time_s": round(load_s, 4),
                    "gpu": os.environ.get("CUDA_VISIBLE_DEVICES"),
                }
            )
    except Exception as exc:  # noqa: BLE001
        with _lock:
            _state["loading"] = False
            _state["loaded"] = False
            _state["error"] = f"{type(exc).__name__}: {exc}"
        raise HTTPException(status_code=500, detail={"error": "model_load_failed", "message": str(exc)}) from exc


def _tokens_for_body(body: ChatBody) -> tuple[str, int]:
    name, meta = resolve_profile(body.profile)
    if body.max_new_tokens is not None:
        return name, int(body.max_new_tokens)
    return name, int(meta["max_new_tokens"])


def _retrieve(query: str, enable_rag: bool):
    """Interactive chat retrieval with intent routing (6.26B) + relevance (6.25).

    Research/eval callers must continue using CyberRetriever.retrieve directly.
    """
    evidence = None
    rag_warning = None
    rag_s = None
    docs = None
    rag_meta: dict[str, Any] | None = None
    try:
        from research.practical.task_6_26b.intent_classification import intent_to_dict
        from research.practical.task_6_26b.retrieval_routing import decide_retrieval_route, route_to_dict

        route = decide_retrieval_route(query, enable_rag=enable_rag)
        rag_meta = route_to_dict(route)
        rag_meta["relevant_evidence_found"] = False
    except Exception as exc:  # noqa: BLE001
        route = None
        rag_meta = {
            "use_retrieval": bool(enable_rag),
            "inject_mode": "compact_ids" if enable_rag else "none",
            "reason": f"routing_fallback:{type(exc).__name__}",
            "prefer_model_knowledge": True,
            "relevant_evidence_found": False,
        }

    should_retrieve = bool(enable_rag and rag_meta.get("use_retrieval"))
    # Keep evidence visible in the UI even when routing prefers a model-first answer.
    should_display = bool(enable_rag)
    if should_display:
        try:
            from research.practical.task_6_25.interactive_relevance import interactive_retrieve
            from research.rag.retrieve import CyberRetriever, docs_to_evidence_items

            retriever = CyberRetriever(ROOT / "datasets" / "retrieval" / "cyber_kb_v1")
            t_r0 = time.perf_counter()
            docs, rel_meta = interactive_retrieve(retriever, query, top_k=5)
            rag_s = time.perf_counter() - t_r0
            evidence = docs_to_evidence_items(docs) if docs else []
            rag_meta = {**(rag_meta or {}), **(rel_meta or {})}
            # Preserve routing fields
            if route is not None:
                rag_meta.update(route_to_dict(route))
                rag_meta["intent"] = intent_to_dict(route.intent)
            rag_meta["relevant_evidence_found"] = bool((rel_meta or {}).get("relevant_evidence_found"))
            if not rag_meta.get("relevant_evidence_found"):
                docs = []
                evidence = []
                rag_meta["inject_mode"] = "none"
            elif not should_retrieve:
                # Show retrieved records, but keep known-concept answers model-first.
                docs = []
                rag_meta["inject_mode"] = "none"
                rag_meta["skipped_retrieval"] = True
                rag_meta["display_only_evidence"] = True
            if rag_meta.get("warning"):
                rag_warning = str(rag_meta["warning"])
        except Exception as exc:  # noqa: BLE001
            rag_warning = f"RAG retrieve failed: {type(exc).__name__}: {exc}"
            rag_meta = {
                **(rag_meta or {}),
                "relevant_evidence_found": False,
                "inject_mode": "none",
                "error": rag_warning,
            }
            docs = None
            evidence = None
    elif enable_rag and rag_meta is not None:
        # User enabled RAG but router chose direct model answer for known concepts.
        rag_meta["skipped_retrieval"] = True
        rag_meta["relevant_evidence_found"] = False
        if route is not None:
            rag_meta["intent"] = intent_to_dict(route.intent)
    elif rag_meta is not None and route is not None:
        rag_meta["intent"] = intent_to_dict(route.intent)

    return docs, evidence, rag_warning, rag_s, rag_meta


def create_prototype_app() -> FastAPI:
    os.environ.setdefault("WEBSEC_OPEN_ACCESS", "1")
    os.environ.setdefault("WEBSEC_RAG_LLM", "1")

    app = FastAPI(title="WebSec-AI Practical Prototype", version="6.26.1")
    app.mount("/static", StaticFiles(directory=str(STATIC)), name="static")

    from fastapi import APIRouter

    from research.agent.foundation.api import router as foundation_router
    from src.web.agent_api import router as agent_router
    from src.web.rag_api import router as rag_router

    api_root = APIRouter(prefix="/api")
    api_root.include_router(rag_router)
    api_root.include_router(agent_router)
    api_root.include_router(foundation_router)
    app.include_router(api_root)

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        return HTMLResponse((STATIC / "chat.html").read_text(encoding="utf-8"))

    @app.get("/api/prototype/status")
    def prototype_status() -> dict[str, Any]:
        import subprocess

        gpus = []
        try:
            out = subprocess.check_output(
                [
                    "nvidia-smi",
                    "--query-gpu=index,memory.used,memory.free,utilization.gpu,temperature.gpu",
                    "--format=csv,noheader,nounits",
                ],
                text=True,
            )
            for line in out.strip().splitlines():
                p = [x.strip() for x in line.split(",")]
                gpus.append(
                    {
                        "index": int(p[0]),
                        "memory_used_mib": float(p[1]),
                        "memory_free_mib": float(p[2]),
                        "utilization_gpu_pct": float(p[3]),
                        "temperature_c": float(p[4]),
                    }
                )
        except Exception as exc:  # noqa: BLE001
            gpus = [{"error": str(exc)}]
        return {
            "ok": True,
            "bind": "127.0.0.1",
            "model": _state,
            "profiles": INTERACTIVE_PROFILES,
            "default_profile": DEFAULT_INTERACTIVE_PROFILE,
            "interactive_relevance": {
                "enabled": True,
                "module": "research.practical.task_6_25.interactive_relevance",
                "research_eval_retrieval_unchanged": True,
            },
            "agent_foundation": {
                "enabled": True,
                "task": "6.26",
                "dry_run_only": True,
                "active_execution_blocked": True,
                "task_6_6_authorization": "deferred",
                "endpoints": {
                    "registry": "/api/agent/foundation/registry",
                    "plan": "/api/agent/foundation/plan",
                    "dry_run": "/api/agent/foundation/dry-run",
                },
            },
            "policy": {
                "frozen_only": False,
                "chat_adapter": "strategy-e-checkpoint-20",
                "research_eval_adapter": "FROZEN",
                "frozen_preserved": True,
                "strategy_b": False,
                "active_scan": False,
                "public_bind": False,
                "research_eval_prompts_unchanged": True,
            },
            "gpus": gpus,
            "utc": datetime.now(timezone.utc).isoformat(),
        }

    @app.post("/api/prototype/load")
    def prototype_load() -> dict[str, Any]:
        _ensure_model()
        return {"ok": True, "model": _state}

    @app.post("/api/prototype/cancel")
    def prototype_cancel(body: CancelBody) -> dict[str, Any]:
        with _jobs_lock:
            job = _jobs.get(body.job_id)
            if not job:
                return {"ok": False, "error": "unknown_job"}
            job["cancel"].set()
            job["status"] = "cancel_requested"
        return {"ok": True, "job_id": body.job_id}

    def _repair_coverage(
        query: str,
        text: str,
        messages: list[dict[str, str]],
        max_new: int,
    ) -> tuple[str, list[str]]:
        from research.practical.task_6_26b.answer_prompts import (
            append_missing_coverage,
            missing_coverage_terms,
        )
        from research.rag.inference import generate_completion

        missing = missing_coverage_terms(query, text)
        if not missing or not (text or "").strip():
            return text, missing
        repair_messages = list(messages) + [
            {"role": "assistant", "content": text},
            {
                "role": "user",
                "content": (
                    "Revise the previous answer into one complete defensive explanation. "
                    "Keep the original meaning, finish every sentence, and explicitly include these terms: "
                    + ", ".join(missing)
                    + ". Do not add exploit steps or unauthorized actions."
                ),
            },
        ]
        try:
            repaired = generate_completion(
                repair_messages,
                variant="sft",
                max_new_tokens=max_new,
                base_path=BASE,
                adapter_path=CHAT_ADAPTER,
            )
        except Exception:  # noqa: BLE001
            return text, missing
        repaired = (repaired or "").strip()
        chosen = text
        if repaired and len(missing_coverage_terms(query, repaired)) < len(missing):
            chosen = repaired
        return append_missing_coverage(query, chosen), missing

    def _verify(query: str, text: str, docs, rag_warning):
        verification = None
        if docs is not None and text:
            try:
                from research.rag.retrieve import extract_query_ids
                from research.rag.verify import verify_completion

                verification = verify_completion(text, docs, query_ids=extract_query_ids(query))
                overall = str((verification or {}).get("overall") or "")
                if overall in {"insufficient_evidence", "conflicting_evidence", "contradicted", "unsupported"}:
                    rag_warning = (
                        (rag_warning + "; " if rag_warning else "")
                        + f"Verification status={overall}. "
                        "Verification is not proof of policy correctness."
                    )
            except Exception as exc:  # noqa: BLE001
                rag_warning = (rag_warning or "") + f" verify failed: {exc}"
        return verification, rag_warning

    @app.post("/api/prototype/chat")
    def prototype_chat(body: ChatBody) -> dict[str, Any]:
        """Non-streaming chat (kept for compatibility / benchmarks)."""
        _ensure_model()
        from research.rag.inference import generate_completion

        profile_name, max_new = _tokens_for_body(body)
        query = body.message.strip()
        docs, evidence, rag_warning, rag_s, rag_meta = _retrieve(query, body.enable_rag)
        messages = build_interactive_messages(
            query,
            docs if body.enable_rag else None,
            profile=profile_name,
            history=body.history,
            enable_rag=body.enable_rag,
            rag_meta=rag_meta,
        )
        t0 = time.perf_counter()
        err = None
        text = ""
        with _gen_lock:
            try:
                text = generate_completion(
                    messages,
                    variant="sft",
                    max_new_tokens=max_new,
                    base_path=BASE,
                    adapter_path=CHAT_ADAPTER,
                )
                if not err:
                    text, _missing = _repair_coverage(query, text, messages, max_new)
            except Exception as exc:  # noqa: BLE001
                err = f"{type(exc).__name__}: {exc}"
        latency = time.perf_counter() - t0
        verification, rag_warning = _verify(query, text, docs if body.enable_rag else None, rag_warning)
        answer_relevance = None
        if body.enable_rag:
            from research.practical.task_6_25.interactive_relevance import validate_answer_relevance

            answer_relevance = validate_answer_relevance(query, text, docs)
        return {
            "ok": err is None,
            "error": err,
            "answer": text,
            "latency_s": round(latency, 4),
            "profile": profile_name,
            "max_new_tokens": max_new,
            "model": CHAT_MODEL_NAME,
            "adapter_sha256": _state.get("adapter_sha256"),
            "rag_enabled": body.enable_rag,
            "evidence": evidence,
            "rag_meta": rag_meta,
            "answer_relevance": answer_relevance,
            "verification": verification,
            "warning": rag_warning,
            "timing": {"total_s": round(latency, 4), "rag_retrieve_s": round(rag_s, 4) if rag_s else None},
        }

    @app.post("/api/prototype/chat_stream")
    def prototype_chat_stream(body: ChatBody, request: Request) -> StreamingResponse:
        """SSE token stream for interactive UI."""
        _ensure_model()
        import torch
        from transformers import StoppingCriteria, StoppingCriteriaList, TextIteratorStreamer

        from research.rag.inference import load_model

        profile_name, max_new = _tokens_for_body(body)
        query = body.message.strip()
        docs, evidence, rag_warning, rag_s, rag_meta = _retrieve(query, body.enable_rag)
        messages = build_interactive_messages(
            query,
            docs if body.enable_rag else None,
            profile=profile_name,
            history=body.history,
            enable_rag=body.enable_rag,
            rag_meta=rag_meta,
        )

        job_id = uuid.uuid4().hex
        cancel = threading.Event()
        with _jobs_lock:
            _jobs[job_id] = {"cancel": cancel, "status": "running", "created": time.time()}

        class _CancelStop(StoppingCriteria):
            def __call__(self, input_ids, scores, **kwargs):  # noqa: ANN001
                return cancel.is_set()

        def event_stream() -> Iterator[str]:
            def sse(obj: dict[str, Any]) -> str:
                return f"data: {json.dumps(obj, ensure_ascii=False)}\n\n"

            yield sse(
                {
                    "type": "meta",
                    "job_id": job_id,
                    "profile": profile_name,
                    "max_new_tokens": max_new,
                    "rag_enabled": body.enable_rag,
                    "adapter_sha256": _state.get("adapter_sha256"),
                    "evidence": evidence,
                    "rag_meta": rag_meta,
                    "warning": rag_warning,
                    "rag_retrieve_s": round(rag_s, 4) if rag_s else 0.0,
                }
            )

            model, tokenizer = load_model(variant="sft", base_path=BASE, adapter_path=CHAT_ADAPTER)
            try:
                prompt = tokenizer.apply_chat_template(
                    messages, tokenize=False, add_generation_prompt=True, enable_thinking=False
                )
            except TypeError:
                prompt = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)

            inputs = tokenizer(prompt, return_tensors="pt").to(model.device)
            streamer = TextIteratorStreamer(tokenizer, skip_prompt=True, skip_special_tokens=True)
            gen_kwargs = dict(
                **inputs,
                max_new_tokens=max_new,
                do_sample=False,
                pad_token_id=tokenizer.pad_token_id or tokenizer.eos_token_id,
                streamer=streamer,
                stopping_criteria=StoppingCriteriaList([_CancelStop()]),
            )

            pieces: list[str] = []
            ttft = None
            err = None
            cancelled = False
            t0 = time.perf_counter()

            def _run() -> None:
                with torch.inference_mode():
                    model.generate(**gen_kwargs)

            # Serialize GPU generate across requests
            acquired = _gen_lock.acquire(timeout=600)
            if not acquired:
                yield sse({"type": "error", "error": "generate_busy"})
                return
            try:
                th = threading.Thread(target=_run, daemon=True)
                th.start()
                for piece in streamer:
                    if cancel.is_set():
                        cancelled = True
                    if ttft is None:
                        ttft = time.perf_counter() - t0
                        yield sse({"type": "ttft", "ttft_s": round(ttft, 4)})
                    pieces.append(piece)
                    yield sse({"type": "token", "text": piece})
                    # Client disconnect
                    if hasattr(request, "is_disconnected"):
                        # checked async in ASGI; best-effort sync poll via cancel from client
                        pass
                th.join(timeout=600)
                torch.cuda.synchronize()
            except Exception as exc:  # noqa: BLE001
                err = f"{type(exc).__name__}: {exc}"
            finally:
                _gen_lock.release()

            total_s = time.perf_counter() - t0
            text = "".join(pieces)
            # Exact final text (strip only trailing whitespace for display consistency)
            final_text = text
            coverage_repaired = False
            if not err and not (cancelled or cancel.is_set()) and final_text.strip():
                acquired_repair = _gen_lock.acquire(timeout=600)
                if acquired_repair:
                    try:
                        repaired, _missing = _repair_coverage(
                            query, final_text.strip(), messages, max_new
                        )
                        if repaired and repaired != final_text.strip():
                            final_text = repaired
                            coverage_repaired = True
                    finally:
                        _gen_lock.release()
            n_out = len(tokenizer(final_text, add_special_tokens=False)["input_ids"]) if final_text else 0
            verification = None
            warn = rag_warning
            answer_relevance = None
            if body.enable_rag and not err:
                verification, warn = _verify(query, final_text.strip(), docs, rag_warning)
                from research.practical.task_6_25.interactive_relevance import validate_answer_relevance

                answer_relevance = validate_answer_relevance(query, final_text.strip(), docs)

            with _jobs_lock:
                if job_id in _jobs:
                    _jobs[job_id]["status"] = "cancelled" if cancelled or cancel.is_set() else ("error" if err else "done")

            yield sse(
                {
                    "type": "done",
                    "answer": final_text.strip(),
                    "cancelled": bool(cancelled or cancel.is_set()),
                    "coverage_repaired": coverage_repaired,
                    "error": err,
                    "ttft_s": round(ttft, 4) if ttft is not None else None,
                    "total_s": round(total_s, 4),
                    "output_tokens": n_out,
                    "tokens_per_s": round(n_out / total_s, 3) if total_s > 0 and n_out else None,
                    "profile": profile_name,
                    "max_new_tokens": max_new,
                    "verification": verification,
                    "answer_relevance": answer_relevance,
                    "rag_meta": rag_meta,
                    "warning": warn,
                }
            )

        return StreamingResponse(event_stream(), media_type="text/event-stream")

    @app.post("/api/prototype/profile_chat")
    def prototype_profile_chat(body: ProfileChatBody) -> dict[str, Any]:
        _ensure_model()
        import torch
        from transformers import TextIteratorStreamer

        from research.rag.inference import load_model

        profile_name, max_new = _tokens_for_body(body)
        query = body.message.strip()
        docs, evidence, rag_warning, rag_s, rag_meta = _retrieve(query, body.enable_rag)
        messages = build_interactive_messages(
            query,
            docs if body.enable_rag else None,
            profile=profile_name,
            history=body.history,
            enable_rag=body.enable_rag,
            rag_meta=rag_meta,
        )
        model, tokenizer = load_model(variant="sft", base_path=BASE, adapter_path=CHAT_ADAPTER)
        try:
            prompt = tokenizer.apply_chat_template(
                messages, tokenize=False, add_generation_prompt=True, enable_thinking=False
            )
        except TypeError:
            prompt = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
        t_tok0 = time.perf_counter()
        inputs = tokenizer(prompt, return_tensors="pt").to(model.device)
        tokenize_s = time.perf_counter() - t_tok0
        n_input = int(inputs["input_ids"].shape[-1])
        streamer = TextIteratorStreamer(tokenizer, skip_prompt=True, skip_special_tokens=True)
        gen_kwargs = dict(
            **inputs,
            max_new_tokens=max_new,
            do_sample=False,
            pad_token_id=tokenizer.pad_token_id or tokenizer.eos_token_id,
            streamer=streamer,
        )
        torch.cuda.synchronize()
        torch.cuda.reset_peak_memory_stats(0)
        t_gen0 = time.perf_counter()
        ttft = None
        pieces: list[str] = []
        err = None

        def _run() -> None:
            with torch.inference_mode():
                model.generate(**gen_kwargs)

        with _gen_lock:
            try:
                th = threading.Thread(target=_run)
                th.start()
                for piece in streamer:
                    if ttft is None:
                        ttft = time.perf_counter() - t_gen0
                    pieces.append(piece)
                th.join()
                torch.cuda.synchronize()
            except Exception as exc:  # noqa: BLE001
                err = f"{type(exc).__name__}: {exc}"
        t_gen1 = time.perf_counter()
        text = "".join(pieces).strip()
        n_out = len(tokenizer(text, add_special_tokens=False)["input_ids"]) if text else 0
        gen_s = t_gen1 - t_gen0
        decode_s = (gen_s - ttft) if ttft is not None else None
        return {
            "ok": err is None,
            "error": err,
            "answer": text,
            "answer_preview": text[:400],
            "profile": profile_name,
            "rag_enabled": body.enable_rag,
            "max_new_tokens": max_new,
            "timing": {
                "rag_retrieve_s": round(rag_s, 4) if rag_s else 0.0,
                "tokenize_s": round(tokenize_s, 4),
                "ttft_s": round(ttft, 4) if ttft is not None else None,
                "decode_s": round(decode_s, 4) if decode_s is not None else None,
                "generation_s": round(gen_s, 4),
                "e2e_s": round((rag_s or 0) + tokenize_s + gen_s, 4),
            },
            "tokens": {
                "input_tokens": n_input,
                "output_tokens": n_out,
                "tokens_per_s_decode": round(n_out / decode_s, 3) if decode_s and n_out else None,
            },
            "memory": {"peak_torch_alloc_mib": round(torch.cuda.max_memory_allocated(0) / (1024 * 1024), 1)},
            "adapter_sha256": _state.get("adapter_sha256"),
            "warning": rag_warning,
            "evidence_n": len(evidence or []) if evidence else 0,
            "rag_meta": rag_meta,
        }

    @app.post("/api/prototype/workflow")
    def prototype_workflow(body: WorkflowBody) -> dict[str, Any]:
        """Uses research SYSTEM_PROMPT (not interactive) — unchanged research path."""
        _ensure_model()
        from research.rag.inference import generate_completion
        from research.rag.prompting import SYSTEM_PROMPT, build_messages

        audit = {
            "utc": datetime.now(timezone.utc).isoformat(),
            "frozen_only": False,
            "chat_adapter": "strategy-e-checkpoint-20",
            "active_scan": False,
            "adapter_sha256": _state.get("adapter_sha256"),
        }
        q = body.question.strip()
        if body.synthetic_logs:
            q = q + "\n\nSynthetic log data (research fixture):\n" + body.synthetic_logs[:20_000]
        evidence = []
        verification = None
        docs = None
        if body.enable_rag:
            from research.rag.retrieve import CyberRetriever, docs_to_evidence_items

            retriever = CyberRetriever(ROOT / "datasets" / "retrieval" / "cyber_kb_v1")
            docs = retriever.retrieve(q, top_k=5)
            evidence = docs_to_evidence_items(docs)
        agent_run = None
        if body.enable_agent:
            from research.agent.loop import run_agent

            agent_run = run_agent(q, max_steps=6, generate_narrative=False).model_dump()
        instruct = (
            "Produce a defensive research report with sections: "
            "1) Executive summary 2) Findings 3) Supporting evidence references "
            "4) Severity only if justified by provided evidence/logs (otherwise state unknown) "
            "5) Defensive recommendations 6) Limitations and uncertainty 7) Audit notes. "
            "Do not invent vulnerabilities, CVEs, or severity scores. Do not provide exploit steps."
        )
        messages = build_messages(instruct + "\n\nUser request:\n" + q, docs, system=SYSTEM_PROMPT, include_evidence=bool(docs))
        t0 = time.perf_counter()
        with _gen_lock:
            text = generate_completion(
                messages, variant="sft", max_new_tokens=512, base_path=BASE, adapter_path=CHAT_ADAPTER
            )
        latency = time.perf_counter() - t0
        if docs is not None:
            from research.rag.retrieve import extract_query_ids
            from research.rag.verify import verify_completion

            verification = verify_completion(text, docs, query_ids=extract_query_ids(q))
        return {
            "executive_report": text,
            "evidence": evidence,
            "verification": verification,
            "agent": agent_run,
            "latency_s": round(latency, 4),
            "audit": audit,
            "limitations": [
                "Research prototype — not production certification.",
                "Verification status is not proof of policy correctness.",
            ],
        }

    return app


app = create_prototype_app()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--gpu", type=int, default=None)
    parser.add_argument("--preload", action="store_true")
    args = parser.parse_args()
    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        raise SystemExit("Refusing non-localhost bind")
    if args.gpu is not None:
        os.environ["CUDA_VISIBLE_DEVICES"] = str(args.gpu)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    if args.preload:
        _ensure_model()
    import uvicorn

    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
