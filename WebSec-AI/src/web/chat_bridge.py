"""Localhost proxy from the research console to the FROZEN chat prototype."""

from __future__ import annotations

import json
import os
from typing import Any, AsyncIterator
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from src.web.auth import RequireRead

router = APIRouter(prefix="/chat-bridge", tags=["chat-bridge"])

_ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}


class ChatBody(BaseModel):
    message: str = Field(..., min_length=1, max_length=20_000)
    history: list[dict[str, str]] = Field(default_factory=list)
    enable_rag: bool = True
    profile: str = Field(default="detailed")
    max_new_tokens: int | None = Field(default=None, ge=32, le=1024)


class CancelBody(BaseModel):
    job_id: str = Field(..., min_length=8, max_length=64)


class WorkflowBody(BaseModel):
    question: str = Field(..., min_length=1, max_length=20_000)
    synthetic_logs: str | None = Field(default=None, max_length=50_000)
    enable_rag: bool = True
    enable_agent: bool = True


class DryRunBody(BaseModel):
    query: str = Field(..., min_length=1, max_length=8000)
    force_live: bool = False


def prototype_base() -> str:
    raw = os.environ.get("WEBSEC_CHAT_PROTOTYPE", "http://127.0.0.1:8787").rstrip("/")
    parsed = urlparse(raw)
    if parsed.scheme not in {"http", "https"} or parsed.hostname not in _ALLOWED_HOSTS:
        raise HTTPException(
            status_code=400,
            detail={"error": "chat_prototype_not_localhost", "message": "Chat prototype must bind localhost."},
        )
    return raw


async def _json_proxy(
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    *,
    timeout: float = 120.0,
) -> JSONResponse:
    url = f"{prototype_base()}{path}"
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            response = await client.request(method, url, json=payload)
    except httpx.RequestError as exc:
        return JSONResponse(
            status_code=503,
            content={
                "ok": False,
                "error": "chat_prototype_unreachable",
                "message": "Start the chatbot server on 127.0.0.1:8787.",
                "detail": str(exc)[:200],
            },
        )
    try:
        body = response.json()
    except ValueError:
        body = {"ok": False, "error": "invalid_prototype_response", "message": response.text[:200]}
    return JSONResponse(status_code=response.status_code, content=body)


@router.get("/status")
async def chat_status(_auth: RequireRead) -> JSONResponse:
    return await _json_proxy("GET", "/api/prototype/status")


@router.post("/load")
async def chat_load(_auth: RequireRead) -> JSONResponse:
    return await _json_proxy("POST", "/api/prototype/load")


@router.post("/chat")
async def chat_once(body: ChatBody, _auth: RequireRead) -> JSONResponse:
    return await _json_proxy("POST", "/api/prototype/chat", body.model_dump())


@router.post("/cancel")
async def chat_cancel(body: CancelBody, _auth: RequireRead) -> JSONResponse:
    return await _json_proxy("POST", "/api/prototype/cancel", body.model_dump())


@router.post("/workflow")
async def chat_workflow(body: WorkflowBody, _auth: RequireRead) -> JSONResponse:
    return await _json_proxy("POST", "/api/prototype/workflow", body.model_dump(), timeout=300.0)


@router.post("/dry-run")
async def chat_dry_run(body: DryRunBody, _auth: RequireRead) -> JSONResponse:
    payload = {"query": body.query, "force_live": False}
    return await _json_proxy("POST", "/api/agent/foundation/dry-run", payload, timeout=180.0)


@router.post("/chat_stream")
async def chat_stream(body: ChatBody, request: Request, _auth: RequireRead) -> StreamingResponse:
    url = f"{prototype_base()}/api/prototype/chat_stream"

    async def gen() -> AsyncIterator[bytes]:
        try:
            timeout = httpx.Timeout(connect=10.0, read=None, write=30.0, pool=10.0)
            async with httpx.AsyncClient(timeout=timeout) as client:
                async with client.stream("POST", url, json=body.model_dump()) as response:
                    if response.status_code >= 400:
                        err = {
                            "type": "error",
                            "error": f"prototype HTTP {response.status_code}",
                        }
                        yield f"data: {json.dumps(err)}\n\n".encode("utf-8")
                        return
                    async for chunk in response.aiter_bytes():
                        if await request.is_disconnected():
                            break
                        yield chunk
        except httpx.RequestError as exc:
            err = {
                "type": "error",
                "error": "chat_prototype_unreachable",
                "detail": str(exc)[:200],
            }
            yield f"data: {json.dumps(err)}\n\n".encode("utf-8")

    return StreamingResponse(gen(), media_type="text/event-stream")
