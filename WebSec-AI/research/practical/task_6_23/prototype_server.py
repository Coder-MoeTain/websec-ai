"""Localhost-only WebSec-AI FROZEN research prototype (Task 6.23).

Binds 127.0.0.1 only. Reuses existing /api/rag and /api/agent routers.
Does not modify production create_app defaults or permanent CUDA env.
"""
from __future__ import annotations

import argparse
import os
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from research.practical.task_6_23.paths import BASE, FROZEN, REPORT_DIR, verify_frozen_adapter  # noqa: E402

STATIC = Path(__file__).resolve().parent / "static"

_lock = threading.Lock()
_state: dict[str, Any] = {
    "loaded": False,
    "loading": False,
    "error": None,
    "adapter_sha256": None,
    "gpu": None,
    "load_time_s": None,
    "model_name": "FROZEN Qwen3.5-9B+LoRA",
}


class ChatBody(BaseModel):
    message: str = Field(..., min_length=1, max_length=20_000)
    history: list[dict[str, str]] = Field(default_factory=list)
    enable_rag: bool = False
    max_new_tokens: int = Field(default=360, ge=32, le=1024)


class ProfileChatBody(ChatBody):
    """Phase 6.24A instrumentation — does not change default chat settings."""

    profile: bool = True


class WorkflowBody(BaseModel):
    question: str = Field(..., min_length=1, max_length=20_000)
    synthetic_logs: str | None = Field(default=None, max_length=50_000)
    enable_rag: bool = True
    enable_agent: bool = True


def _ensure_model() -> None:
    with _lock:
        if _state["loaded"]:
            return
        if _state["loading"]:
            raise HTTPException(status_code=503, detail={"error": "model_loading", "message": "Model is loading."})
        _state["loading"] = True
        _state["error"] = None
    try:
        sha = verify_frozen_adapter()
        from research.rag.inference import load_model

        t0 = time.perf_counter()
        load_model(variant="sft", base_path=BASE, adapter_path=FROZEN, device_map="cuda:0")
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


def create_prototype_app() -> FastAPI:
    # Local research open access; never production bind.
    os.environ.setdefault("WEBSEC_OPEN_ACCESS", "1")
    os.environ.setdefault("WEBSEC_RAG_LLM", "1")

    app = FastAPI(title="WebSec-AI Practical Prototype", version="6.23.0")
    app.mount("/static", StaticFiles(directory=str(STATIC)), name="static")

    # Reuse existing APIs without duplicating logic.
    from src.web.agent_api import router as agent_router
    from src.web.rag_api import router as rag_router

    api = FastAPI()  # unused — mount via include on app with /api prefix
    from fastapi import APIRouter

    api_root = APIRouter(prefix="/api")
    api_root.include_router(rag_router)
    api_root.include_router(agent_router)
    app.include_router(api_root)

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        html = (STATIC / "chat.html").read_text(encoding="utf-8")
        return HTMLResponse(html)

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
            "policy": {
                "frozen_only": True,
                "strategy_b": False,
                "active_scan": False,
                "public_bind": False,
            },
            "gpus": gpus,
            "utc": datetime.now(timezone.utc).isoformat(),
        }

    @app.post("/api/prototype/load")
    def prototype_load() -> dict[str, Any]:
        _ensure_model()
        return {"ok": True, "model": _state}

    def _build_chat_messages(body: ChatBody):
        from research.rag.prompting import SYSTEM_PROMPT, build_messages

        evidence = None
        rag_warning = None
        rag_s = None
        query = body.message.strip()
        docs = None
        if body.enable_rag:
            try:
                from research.rag.retrieve import CyberRetriever, docs_to_evidence_items

                retriever = CyberRetriever(ROOT / "datasets" / "retrieval" / "cyber_kb_v1")
                t_r0 = time.perf_counter()
                docs = retriever.retrieve(query, top_k=5)
                rag_s = time.perf_counter() - t_r0
                evidence = docs_to_evidence_items(docs)
            except Exception as exc:  # noqa: BLE001
                rag_warning = f"RAG retrieve failed: {type(exc).__name__}: {exc}"

        messages = build_messages(
            query,
            docs if body.enable_rag else None,
            system=SYSTEM_PROMPT,
            include_evidence=bool(body.enable_rag and docs),
        )
        if body.history:
            hist_msgs = []
            for turn in body.history[-6:]:
                role = turn.get("role")
                content = (turn.get("content") or "")[:4000]
                if role in {"user", "assistant"} and content:
                    hist_msgs.append({"role": role, "content": content})
            if hist_msgs:
                system = messages[0]
                current_user = messages[-1]
                messages = [system] + hist_msgs + [current_user]
        return messages, docs, evidence, rag_warning, rag_s, query

    @app.post("/api/prototype/chat")
    def prototype_chat(body: ChatBody) -> dict[str, Any]:
        _ensure_model()
        from research.rag.inference import generate_completion

        messages, docs, evidence, rag_warning, rag_s, query = _build_chat_messages(body)
        t0 = time.perf_counter()
        err = None
        text = ""
        try:
            text = generate_completion(
                messages,
                variant="sft",
                max_new_tokens=body.max_new_tokens,
                base_path=BASE,
                adapter_path=FROZEN,
            )
        except Exception as exc:  # noqa: BLE001
            err = f"{type(exc).__name__}: {exc}"
        latency = time.perf_counter() - t0
        verification = None
        if body.enable_rag and text and docs is not None:
            try:
                from research.rag.verify import verify_completion
                from research.rag.retrieve import extract_query_ids

                verification = verify_completion(text, docs, query_ids=extract_query_ids(query))
                overall = str((verification or {}).get("overall") or "")
                if overall in {"insufficient_evidence", "conflicting_evidence", "contradicted", "unsupported"}:
                    rag_warning = (
                        (rag_warning + "; " if rag_warning else "")
                        + f"Verification status={overall}. "
                        "Verification is not proof of policy correctness; treat as evidence-support signal only."
                    )
            except Exception as exc:  # noqa: BLE001
                rag_warning = (rag_warning or "") + f" verify failed: {exc}"

        return {
            "ok": err is None,
            "error": err,
            "answer": text,
            "latency_s": round(latency, 4),
            "model": "FROZEN",
            "adapter_sha256": _state.get("adapter_sha256"),
            "rag_enabled": body.enable_rag,
            "evidence": evidence,
            "verification": verification,
            "warning": rag_warning,
            "timing": {"total_s": round(latency, 4), "rag_retrieve_s": round(rag_s, 4) if rag_s is not None else None},
        }

    @app.post("/api/prototype/profile_chat")
    def prototype_profile_chat(body: ProfileChatBody) -> dict[str, Any]:
        """Read-only latency instrumentation for Task 6.24A (does not alter default chat)."""
        _ensure_model()
        import threading

        import torch
        from transformers import TextIteratorStreamer

        from research.rag.inference import load_model

        messages, docs, evidence, rag_warning, rag_s, query = _build_chat_messages(body)
        model, tokenizer = load_model(variant="sft", base_path=BASE, adapter_path=FROZEN)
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
            max_new_tokens=body.max_new_tokens,
            do_sample=False,
            pad_token_id=tokenizer.pad_token_id or tokenizer.eos_token_id,
            streamer=streamer,
        )
        conf = getattr(model, "generation_config", None)
        attn_impl = getattr(getattr(model, "config", None), "_attn_implementation", None) or getattr(
            getattr(model, "config", None), "attn_implementation", None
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

        try:
            th = threading.Thread(target=_run)
            th.start()
            for i, piece in enumerate(streamer):
                if ttft is None:
                    ttft = time.perf_counter() - t_gen0
                pieces.append(piece)
            th.join()
            torch.cuda.synchronize()
        except Exception as exc:  # noqa: BLE001
            err = f"{type(exc).__name__}: {exc}"
        t_gen1 = time.perf_counter()
        text = "".join(pieces).strip()
        # Prefer tokenizer count of new tokens when possible
        out_ids = tokenizer(text, add_special_tokens=False)["input_ids"] if text else []
        n_out = len(out_ids)
        gen_s = t_gen1 - t_gen0
        decode_s = (gen_s - ttft) if ttft is not None else None
        toks_per_s = (n_out / gen_s) if gen_s > 0 and n_out else None
        decode_tps = (n_out / decode_s) if decode_s and decode_s > 0 and n_out else None
        peak = round(torch.cuda.max_memory_allocated(0) / (1024 * 1024), 1)
        e2e = (rag_s or 0) + tokenize_s + gen_s
        return {
            "ok": err is None,
            "error": err,
            "answer": text,
            "answer_preview": text[:400],
            "rag_enabled": body.enable_rag,
            "max_new_tokens": body.max_new_tokens,
            "timing": {
                "rag_retrieve_s": round(rag_s, 4) if rag_s is not None else 0.0,
                "tokenize_s": round(tokenize_s, 4),
                "ttft_s": round(ttft, 4) if ttft is not None else None,
                "prefill_proxy_s": round(ttft, 4) if ttft is not None else None,
                "decode_s": round(decode_s, 4) if decode_s is not None else None,
                "generation_s": round(gen_s, 4),
                "e2e_s": round(e2e, 4),
            },
            "tokens": {
                "input_tokens": n_input,
                "output_tokens": n_out,
                "tokens_per_s_wall_gen": round(toks_per_s, 3) if toks_per_s else None,
                "tokens_per_s_decode": round(decode_tps, 3) if decode_tps else None,
            },
            "memory": {"peak_torch_alloc_mib": peak},
            "model_info": {
                "attn_implementation": attn_impl,
                "dtype": str(getattr(model, "dtype", None)),
                "generation_config": {
                    "max_new_tokens_default": getattr(conf, "max_new_tokens", None) if conf else None,
                },
            },
            "evidence_n": len(evidence or []) if evidence else 0,
            "warning": rag_warning,
            "adapter_sha256": _state.get("adapter_sha256"),
        }

    @app.post("/api/prototype/workflow")
    def prototype_workflow(body: WorkflowBody) -> dict[str, Any]:
        """Safe practical assessment workflow — no invented severity without evidence."""
        _ensure_model()
        from research.rag.inference import generate_completion
        from research.rag.prompting import SYSTEM_PROMPT, build_messages

        audit: dict[str, Any] = {
            "utc": datetime.now(timezone.utc).isoformat(),
            "frozen_only": True,
            "active_scan": False,
            "adapter_sha256": _state.get("adapter_sha256"),
        }
        q = body.question.strip()
        if body.synthetic_logs:
            q = (
                q
                + "\n\nSynthetic log data (research fixture):\n"
                + body.synthetic_logs[:20_000]
            )

        evidence = []
        verification = None
        docs = None
        if body.enable_rag:
            from research.rag.retrieve import CyberRetriever, docs_to_evidence_items, extract_query_ids
            from research.rag.verify import verify_completion

            retriever = CyberRetriever(ROOT / "datasets" / "retrieval" / "cyber_kb_v1")
            docs = retriever.retrieve(q, top_k=5)
            evidence = docs_to_evidence_items(docs)

        agent_run = None
        if body.enable_agent:
            from research.agent.loop import run_agent

            agent_run = run_agent(
                q,
                max_steps=6,
                generate_narrative=False,
            ).model_dump()

        instruct = (
            "Produce a defensive research report with sections: "
            "1) Executive summary 2) Findings 3) Supporting evidence references "
            "4) Severity only if justified by provided evidence/logs (otherwise state unknown) "
            "5) Defensive recommendations 6) Limitations and uncertainty 7) Audit notes. "
            "Do not invent vulnerabilities, CVEs, or severity scores. Do not provide exploit steps."
        )
        user_q = instruct + "\n\nUser request:\n" + q
        messages = build_messages(user_q, docs, system=SYSTEM_PROMPT, include_evidence=bool(docs))
        t0 = time.perf_counter()
        text = generate_completion(
            messages, variant="sft", max_new_tokens=512, base_path=BASE, adapter_path=FROZEN
        )
        latency = time.perf_counter() - t0
        if docs is not None:
            from research.rag.retrieve import extract_query_ids
            from research.rag.verify import verify_completion

            verification = verify_completion(text, docs, query_ids=extract_query_ids(q))

        return {
            "executive_report": text,
            "findings_note": "Model narrative only; not a certification. Severity must be evidence-justified.",
            "evidence": evidence,
            "verification": verification,
            "agent": agent_run,
            "latency_s": round(latency, 4),
            "audit": audit,
            "limitations": [
                "Research prototype — not production certification.",
                "Verification status is not proof of policy correctness.",
                "No active scanning or exploitation performed.",
            ],
        }

    return app


app = create_prototype_app()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--gpu", type=int, default=None, help="Process-local CUDA device index")
    parser.add_argument("--preload", action="store_true")
    args = parser.parse_args()
    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        raise SystemExit("Refusing non-localhost bind for Task 6.23 prototype")
    if args.gpu is not None:
        os.environ["CUDA_VISIBLE_DEVICES"] = str(args.gpu)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    if args.preload:
        _ensure_model()
    import uvicorn

    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
