"""Autonomous session APIs — compatible with Command Center conventions."""

from __future__ import annotations

import asyncio
import json
from typing import Any, AsyncIterator

from fastapi import APIRouter, Body, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from research.autonomous_execution_v1 import agent as auto_agent
from research.autonomous_execution_v1.policy import LAB_TARGET, policy_document
from research.autonomous_execution_v1.session import STORE
from src.web.auth import RequireRead

router = APIRouter(
    prefix="/research/command-center/autonomous",
    tags=["phase8-command-center-autonomous"],
)


class CreateBody(BaseModel):
    objective: str = Field(min_length=3, max_length=2000)
    operator_id: str = Field(min_length=1, max_length=200)
    mode: str = "DRY_RUN"
    target_url: str = LAB_TARGET
    session_policy: dict[str, Any] | None = None


class ModeBody(BaseModel):
    mode: str


class BindAuthBody(BaseModel):
    authorization: dict[str, Any]


def _sess(session_id: str):
    s = STORE.get(session_id)
    if not s:
        raise HTTPException(status_code=404, detail={"error": "session_not_found"})
    return s


@router.get("/policy")
def get_policy(_auth: RequireRead) -> dict[str, Any]:
    return policy_document()


@router.get("/sessions")
def list_sessions(_auth: RequireRead) -> dict[str, Any]:
    return {"sessions": STORE.list()}


@router.post("/sessions")
def create_session(body: CreateBody, _auth: RequireRead) -> dict[str, Any]:
    from src.web.artex_api import refuse_attack_objective

    refuse_attack_objective(body.objective)
    if body.mode not in {"DRY_RUN", "LIVE"}:
        raise HTTPException(status_code=400, detail={"error": "invalid_mode"})
    try:
        sess = STORE.create(
            objective=body.objective,
            operator_id=body.operator_id,
            mode=body.mode,  # type: ignore[arg-type]
            target_url=body.target_url,
            session_policy=body.session_policy,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail={"error": str(exc)}) from exc
    return {"ok": True, "status": sess.to_status()}


@router.get("/sessions/{session_id}")
def session_status(session_id: str, _auth: RequireRead) -> dict[str, Any]:
    return {"ok": True, "status": _sess(session_id).to_status()}


@router.post("/sessions/{session_id}/mode")
def set_mode(session_id: str, body: ModeBody, _auth: RequireRead) -> dict[str, Any]:
    _sess(session_id)
    result = auto_agent.set_mode(session_id, body.mode)
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result)
    return result


@router.post("/sessions/{session_id}/authorization")
def bind_auth(session_id: str, body: BindAuthBody, _auth: RequireRead) -> dict[str, Any]:
    _sess(session_id)
    result = auto_agent.bind_authorization(session_id, body.authorization)
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result)
    return result


@router.post("/sessions/{session_id}/start")
def start(session_id: str, _auth: RequireRead) -> dict[str, Any]:
    _sess(session_id)
    result = auto_agent.run_session(session_id)
    if not result.get("ok") and result.get("error") not in {
        "cancelled",
        "live_not_enabled_in_this_task",
    }:
        # Still return body for blocked/completed-with-issues
        return result
    return result


@router.post("/sessions/{session_id}/pause")
def pause(session_id: str, _auth: RequireRead) -> dict[str, Any]:
    return auto_agent.pause(session_id)


@router.post("/sessions/{session_id}/resume")
def resume(session_id: str, _auth: RequireRead) -> dict[str, Any]:
    return auto_agent.resume(session_id)


@router.post("/sessions/{session_id}/cancel")
def cancel(session_id: str, _auth: RequireRead) -> dict[str, Any]:
    return auto_agent.cancel(session_id)


@router.get("/sessions/{session_id}/history")
def history(session_id: str, _auth: RequireRead) -> dict[str, Any]:
    sess = _sess(session_id)
    return {
        "session_id": session_id,
        "executions": [
            {
                "execution_id": e.execution_id,
                "tool_id": e.tool_id,
                "arguments": e.arguments,
                "status": e.status,
                "started_at": e.started_at,
                "finished_at": e.finished_at,
                "exit_code": e.exit_code,
                "stdout": e.stdout,
                "stderr": e.stderr,
                "observation_id": e.observation_id,
                "artifact_sha256": e.artifact_sha256,
                "scanners_executed": e.scanners_executed,
                "is_simulation": e.is_simulation,
                "rationale": e.rationale,
                "authorization_id": e.authorization_id,
                "error": e.error,
            }
            for e in sess.executions
        ],
    }


@router.get("/sessions/{session_id}/observations")
def observations(session_id: str, _auth: RequireRead) -> dict[str, Any]:
    sess = _sess(session_id)
    return {
        "session_id": session_id,
        "observations": sess.observations,
        "evidence_nodes": sess.evidence_nodes,
        "evidence_edges": sess.evidence_edges,
        "findings": sess.findings,
        "assessment_report": sess.assessment_report,
    }


@router.get("/sessions/{session_id}/events/stream")
async def events_stream(
    session_id: str,
    _auth: RequireRead,
    delay_ms: int = Query(100, ge=0, le=2000),
    since_seq: int = Query(0, ge=0),
) -> StreamingResponse:
    sess = _sess(session_id)

    async def gen() -> AsyncIterator[bytes]:
        yield b"event: meta\ndata: " + json.dumps(
            {
                "session_id": session_id,
                "mode": sess.mode,
                "is_simulation": sess.mode == "DRY_RUN",
                "schema_version": "websec_autonomous_sse_v1.0.0",
            }
        ).encode() + b"\n\n"
        last = since_seq
        # Snapshot existing events then poll briefly
        for _ in range(50):
            events = [e for e in sess.events if e["seq"] > last]
            for ev in events:
                last = ev["seq"]
                yield b"event: agent\ndata: " + json.dumps(ev).encode() + b"\n\n"
            if sess.status in {"COMPLETED", "CANCELLED", "BLOCKED", "FAILED"}:
                break
            if delay_ms:
                await asyncio.sleep(delay_ms / 1000.0)
            else:
                break
        yield b"event: end\ndata: " + json.dumps({"last_seq": last}).encode() + b"\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream")
