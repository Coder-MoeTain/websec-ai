"""Read-only RAG + Evidence Verification API with production controls."""

from __future__ import annotations

import os
import threading
import time
from collections import deque
from functools import lru_cache
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from src.web.auth import RequireDetect, RequireEvaluate, RequireRead, production_mode
from src.web.logging_utils import configure_logging

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INDEX = ROOT / "datasets" / "retrieval" / "cyber_kb_v1"

router = APIRouter(prefix="/rag", tags=["rag-v1"])
_log = configure_logging()

# RAG-specific rate limiter (separate from global middleware)
_rag_hits: dict[str, deque[float]] = {}
_rag_lock = threading.Lock()


class RetrieveBody(BaseModel):
    query: str = Field(..., min_length=1, max_length=20_000)
    top_k: int = Field(default=5, ge=1, le=50)
    sources: list[str] | None = None
    require_exact_ids: bool = False


class VerifyBody(BaseModel):
    completion: str = Field(..., min_length=0, max_length=100_000)
    query: str | None = Field(default=None, max_length=20_000)
    top_k: int = Field(default=5, ge=1, le=50)
    retrieved: list[dict[str, Any]] | None = None


class QueryBody(BaseModel):
    query: str = Field(..., min_length=1, max_length=20_000)
    top_k: int = Field(default=5, ge=1, le=50)
    sources: list[str] | None = None
    generate: bool = False
    max_new_tokens: int = Field(default=360, ge=16, le=2048)
    model_variant: str = Field(default="sft", pattern="^(sft|base)$")
    request_human_review: bool = False


class HumanReviewResolveBody(BaseModel):
    resolution: str = Field(..., min_length=1, max_length=20_000)
    status: str = Field(default="resolved", pattern="^(resolved|rejected|needs_info)$")


def _index_dir() -> Path:
    override = os.environ.get("WEBSEC_RAG_INDEX", "").strip()
    return Path(override) if override else DEFAULT_INDEX


def _rag_rate_limit() -> int:
    raw = os.environ.get("WEBSEC_RAG_RATE_LIMIT", "").strip()
    if raw:
        return int(raw)
    # Defaults: stricter in production
    return 30 if production_mode() else int(os.environ.get("WEBSEC_RAG_RATE_LIMIT_DEV", "120") or "120")


def _rag_rate_window() -> float:
    return float(os.environ.get("WEBSEC_RAG_RATE_WINDOW_SECONDS", "60") or "60")


def _enforce_rag_rate(request: Request) -> None:
    limit = _rag_rate_limit()
    if limit <= 0:
        return
    from src.web.middleware import rate_identity

    key = "rag:" + rate_identity(request.scope)
    now = time.monotonic()
    window = _rag_rate_window()
    with _rag_lock:
        bucket = _rag_hits.setdefault(key, deque())
        while bucket and now - bucket[0] > window:
            bucket.popleft()
        if len(bucket) >= limit:
            raise HTTPException(
                status_code=429,
                detail={
                    "error": "rag_rate_limited",
                    "message": "Too many RAG requests.",
                    "retry_after": int(window),
                },
            )
        bucket.append(now)


@lru_cache(maxsize=1)
def _retriever():
    from research.rag.retrieve import CyberRetriever

    path = _index_dir()
    if not (path / "documents.jsonl").exists():
        raise FileNotFoundError(f"RAG index missing at {path}")
    return CyberRetriever(path)


def _audit(event: str, payload: dict[str, Any], request: Request | None = None) -> None:
    from research.rag.events import log_event

    body = {**payload, "audit": True}
    if request is not None:
        body["request_id"] = getattr(request.state, "request_id", None)
        body["client"] = (request.client.host if request.client else None)
    log_event(event, body)
    _log.info("rag_audit %s", event, extra={"request_id": body.get("request_id")})


@router.get("/status")
def rag_status(request: Request, _principal: RequireRead) -> dict[str, Any]:
    _enforce_rag_rate(request)
    path = _index_dir()
    manifest = {}
    if (path / "manifest.json").exists():
        import json

        manifest = json.loads((path / "manifest.json").read_text(encoding="utf-8"))
    dense_meta = {}
    dense_path = path / "dense_meta.json"
    if dense_path.exists():
        import json

        dense_meta = json.loads(dense_path.read_text(encoding="utf-8"))
    llm = os.environ.get("WEBSEC_RAG_LLM", "").strip().lower() in {"1", "true", "yes"}
    return {
        "ok": (path / "documents.jsonl").exists(),
        "index_dir": str(path),
        "manifest": {
            k: manifest.get(k)
            for k in (
                "built_at_utc",
                "schema_version",
                "n_documents",
                "n_unsw_lookup_keys",
                "stats",
                "availability",
                "unsw_mode",
            )
            if k in manifest
        },
        "dense_retrieval": dense_meta,
        "llm_generation_enabled": llm,
        "strict_verification_gate": True,
        "rate_limit": {"limit": _rag_rate_limit(), "window_seconds": _rag_rate_window()},
        "read_only": True,
        "safety": {
            "no_shell_execution": True,
            "no_unauthorized_scanning": True,
            "no_destructive_operations": True,
            "human_review_path": "/api/rag/human-review",
        },
        "auth": {"production_mode": production_mode()},
    }


@router.post("/retrieve")
def rag_retrieve(body: RetrieveBody, request: Request, _principal: RequireRead) -> dict[str, Any]:
    _enforce_rag_rate(request)
    try:
        retriever = _retriever()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail={"error": "rag_index_missing", "message": str(exc)}) from exc
    from research.rag.retrieve import docs_to_evidence_items, extract_query_ids

    hits = retriever.retrieve(
        body.query,
        top_k=body.top_k,
        sources=body.sources,
        require_exact_ids=body.require_exact_ids,
    )
    qids = extract_query_ids(body.query)
    _audit(
        "api_retrieve",
        {"query": body.query, "query_ids": qids, "n_hits": len(hits), "sources": body.sources},
        request,
    )
    return {
        "query": body.query,
        "query_ids": qids,
        "n_hits": len(hits),
        "evidence": docs_to_evidence_items(hits),
        "hits": [
            {
                "doc_id": h.get("doc_id"),
                "source": h.get("source"),
                "match": h.get("match"),
                "matched_id": h.get("matched_id"),
                "score": h.get("score"),
                "labels": h.get("labels"),
                "source_ref": h.get("source_ref"),
            }
            for h in hits
        ],
    }


@router.post("/verify")
def rag_verify(body: VerifyBody, request: Request, _principal: RequireRead) -> dict[str, Any]:
    _enforce_rag_rate(request)
    from research.rag.retrieve import extract_query_ids
    from research.rag.verify import verify_completion

    docs = body.retrieved
    if docs is None:
        if not body.query:
            raise HTTPException(
                status_code=400,
                detail={"error": "missing_input", "message": "Provide retrieved docs or a query."},
            )
        try:
            retriever = _retriever()
        except FileNotFoundError as exc:
            raise HTTPException(status_code=503, detail={"error": "rag_index_missing", "message": str(exc)}) from exc
        docs = retriever.retrieve(body.query, top_k=body.top_k)
    qids = extract_query_ids(body.query or "")
    result = verify_completion(body.completion, docs, query_ids=qids)
    _audit(
        "api_verify",
        {
            "query": body.query,
            "overall": result.get("overall"),
            "n_docs": len(docs or []),
            "answer_preview": (body.completion or "")[:200],
        },
        request,
    )
    return result


@router.post("/query")
def rag_query(body: QueryBody, request: Request, principal: RequireDetect) -> dict[str, Any]:
    """Full RAG pipeline with strict verification gate. Generation requires WEBSEC_RAG_LLM=1."""
    _enforce_rag_rate(request)
    try:
        retriever = _retriever()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail={"error": "rag_index_missing", "message": str(exc)}) from exc

    if body.generate and os.environ.get("WEBSEC_RAG_LLM", "").strip().lower() not in {"1", "true", "yes"}:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "llm_disabled",
                "message": "Set WEBSEC_RAG_LLM=1 to enable model generation. Retrieval-only remains available.",
            },
        )
    if body.generate and production_mode() and principal.via == "open":
        raise HTTPException(
            status_code=401,
            detail={"error": "auth_required", "message": "LLM generation requires authenticated access in production."},
        )

    from research.rag.human_review import enqueue_review
    from research.rag.pipeline import run_rag

    response = run_rag(
        body.query,
        top_k=body.top_k,
        sources=body.sources,
        generate=body.generate,
        model_variant=body.model_variant,
        max_new_tokens=body.max_new_tokens,
        retriever=retriever,
    )
    payload = response.model_dump_json_safe()
    gate = bool((payload.get("safety") or {}).get("verification_gate_applied"))
    recommend = bool((payload.get("safety") or {}).get("human_review_recommended"))
    review_item = None
    if body.request_human_review or gate or recommend:
        review_item = enqueue_review(
            query=body.query,
            response=payload,
            reason="gate" if gate else ("explicit_request" if body.request_human_review else "uncertainty"),
            requested_by=f"{principal.role}:{principal.via}",
        )
        payload["human_review"] = {
            "queued": True,
            "review_id": review_item["review_id"],
            "status": review_item["status"],
        }
    _audit(
        "api_query",
        {
            "query": body.query,
            "generate": body.generate,
            "verification_status": payload.get("verification_status"),
            "gate_applied": gate,
            "human_review_id": (review_item or {}).get("review_id"),
            "answer_preview": (payload.get("answer") or "")[:200],
        },
        request,
    )
    return payload


@router.get("/human-review")
def list_human_reviews(
    request: Request,
    _principal: RequireEvaluate,
    status: str | None = "pending",
    limit: int = 100,
) -> dict[str, Any]:
    _enforce_rag_rate(request)
    from research.rag.human_review import list_reviews

    items = list_reviews(status=status, limit=min(limit, 500))
    _audit("api_human_review_list", {"status": status, "n": len(items)}, request)
    return {"items": items, "n": len(items)}


@router.post("/human-review/{review_id}/resolve")
def resolve_human_review(
    review_id: str,
    body: HumanReviewResolveBody,
    request: Request,
    principal: RequireEvaluate,
) -> dict[str, Any]:
    _enforce_rag_rate(request)
    from research.rag.human_review import resolve_review

    item = resolve_review(
        review_id,
        resolution=body.resolution,
        resolver=f"{principal.role}:{principal.token_fingerprint}",
        status=body.status,
    )
    if item is None:
        raise HTTPException(status_code=404, detail={"error": "review_not_found", "review_id": review_id})
    _audit(
        "api_human_review_resolve",
        {"review_id": review_id, "status": body.status, "resolver": principal.role},
        request,
    )
    return item


@router.get("/audit/recent")
def recent_audit(request: Request, _principal: RequireEvaluate, limit: int = 100) -> dict[str, Any]:
    """Tail recent RAG audit events from the append-only log."""
    _enforce_rag_rate(request)
    import json

    from research.rag.events import DEFAULT_LOG

    path = DEFAULT_LOG
    if not path.exists():
        return {"events": [], "n": 0}
    lines = path.read_text(encoding="utf-8").splitlines()
    events = []
    for line in lines[-max(1, min(limit, 1000)) :]:
        if not line.strip():
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return {"events": events, "n": len(events)}
