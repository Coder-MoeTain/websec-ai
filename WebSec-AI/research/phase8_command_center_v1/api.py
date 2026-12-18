"""Read-only FastAPI routes for Phase 8 Command Center UI."""

from __future__ import annotations

import asyncio
import json
from typing import Any, AsyncIterator

from fastapi import APIRouter, Body, HTTPException, Query
from fastapi.responses import Response, StreamingResponse

from research.phase8_command_center_v1 import service as svc
from src.web.auth import RequireRead

router = APIRouter(prefix="/research/command-center", tags=["phase8-command-center"])


@router.get("/status")
def status(_auth: RequireRead) -> dict[str, Any]:
    health: dict[str, Any] | None = None
    try:
        from src.web.health import health_model

        health = health_model()
    except Exception as exc:  # noqa: BLE001
        health = {"available": None, "error": str(exc)[:200]}
    return svc.status_payload(health_model=health)


@router.get("/tools")
def tools(_auth: RequireRead) -> dict[str, Any]:
    return {"tools": svc.tools_status()}


@router.get("/authorization")
def authorization(_auth: RequireRead) -> dict[str, Any]:
    return svc.load_authorization()


@router.get("/assessment")
def assessment(_auth: RequireRead) -> dict[str, Any]:
    return svc.assessment_snapshot()


@router.get("/model")
def model(_auth: RequireRead) -> dict[str, Any]:
    return svc.model_status()


@router.get("/executions")
def executions(_auth: RequireRead) -> dict[str, Any]:
    return {"executions": svc.executions()}


@router.get("/executions/{execution_id}")
def execution_detail(execution_id: str, _auth: RequireRead) -> dict[str, Any]:
    art = svc.execution_by_id(execution_id)
    if not art:
        raise HTTPException(status_code=404, detail={"error": "execution_not_found"})
    return {"execution": art}


@router.get("/executions/{execution_id}/stdout")
def execution_stdout(
    execution_id: str,
    _auth: RequireRead,
    max_bytes: int = Query(2_000_000, ge=1, le=5_000_000),
) -> Response:
    path = svc.raw_stdout_path(execution_id)
    if not path:
        raise HTTPException(status_code=404, detail={"error": "stdout_not_found"})
    data = path.read_bytes()[:max_bytes]
    art = svc.execution_by_id(execution_id) or {}
    return Response(
        content=data,
        media_type="text/plain; charset=utf-8",
        headers={
            "X-Execution-Id": execution_id,
            "X-Tool-Id": str(art.get("tool_id") or ""),
            "X-Stdout-SHA256": str(art.get("stdout_sha256") or ""),
            "X-Truncated": "1" if path.stat().st_size > max_bytes else "0",
            "Cache-Control": "no-store",
        },
    )


@router.get("/executions/{execution_id}/stderr")
def execution_stderr(
    execution_id: str,
    _auth: RequireRead,
    max_bytes: int = Query(500_000, ge=1, le=2_000_000),
) -> Response:
    path = svc.raw_stderr_path(execution_id)
    if not path:
        raise HTTPException(status_code=404, detail={"error": "stderr_not_found"})
    data = path.read_bytes()[:max_bytes]
    return Response(
        content=data,
        media_type="text/plain; charset=utf-8",
        headers={"X-Execution-Id": execution_id, "Cache-Control": "no-store"},
    )


@router.get("/timeline")
def timeline(_auth: RequireRead) -> dict[str, Any]:
    return {"events": svc.build_timeline()}


@router.get("/findings")
def findings(_auth: RequireRead) -> dict[str, Any]:
    return svc.findings_bundle()


@router.delete("/findings/{finding_id}")
def delete_finding(finding_id: str, _auth: RequireRead) -> dict[str, Any]:
    """Soft-delete a previous finding from Command Center UI (overlay; pilot JSON untouched)."""
    result = svc.delete_finding(
        finding_id,
        operator_id=getattr(_auth, "token_fingerprint", None) or "operator",
    )
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result)
    return result


@router.get("/recommendations")
def recommendations(
    _auth: RequireRead,
    auto_analyze: bool = Query(True),
) -> dict[str, Any]:
    """Finding-driven tool recommendations. Never executes scanners."""
    return svc.recommendations_pack(auto_analyze=auto_analyze)


@router.post("/recommendations/analyze")
def recommendations_analyze(
    _auth: RequireRead,
    body: dict[str, Any] = Body(default_factory=dict),
) -> dict[str, Any]:
    """Analyze one finding and record an AI recommendation (no tool execution)."""
    finding_id = str(body.get("finding_id") or "").strip()
    if not finding_id:
        raise HTTPException(status_code=400, detail={"error": "finding_id_required"})
    # injected_model_response is test-only; still validated against registry
    injected = body.get("injected_model_response")
    if injected is not None:
        injected = str(injected)
    result = svc.analyze_finding_recommendation(
        finding_id,
        injected_model_response=injected,
    )
    if not result.get("ok"):
        raise HTTPException(status_code=404, detail=result)
    return result


@router.post("/recommendations/select")
def recommendations_select(
    _auth: RequireRead,
    body: dict[str, Any] = Body(default_factory=dict),
) -> dict[str, Any]:
    """Phase 8.10 — human selects a tool. Does not approve or execute."""
    result = svc.recommendation_select_tool(body)
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result)
    return result


@router.post("/recommendations/approve")
def recommendations_approve(
    _auth: RequireRead,
    body: dict[str, Any] = Body(default_factory=dict),
) -> dict[str, Any]:
    """Phase 8.10 — bind selection to operator-issued authorization. No scanner launch."""
    result = svc.recommendation_approve_action(body)
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result)
    return result


@router.post("/recommendations/execute")
def recommendations_execute(
    _auth: RequireRead,
    body: dict[str, Any] = Body(default_factory=dict),
) -> dict[str, Any]:
    """Phase 8.10 — execute approved action. Default mode DRY_RUN (no scanners)."""
    result = svc.recommendation_execute_approved(body)
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result)
    return result


@router.get("/reports/phase8")
def reports_phase8(_auth: RequireRead) -> dict[str, Any]:
    """Additive Phase 8 pilot Reports summary (read-only sealed metrics)."""
    return svc.phase8_reports_pack()


@router.get("/activity-log")
def activity_log(_auth: RequireRead) -> dict[str, Any]:
    """Read-only AI Agent Activity Log from sealed Phase 8 pilot records."""
    return svc.activity_log_pack()


@router.get("/evidence-graph")
def evidence_graph(_auth: RequireRead) -> dict[str, Any]:
    return svc.evidence_graph_projection()


@router.get("/events/stream")
async def events_stream(
    _auth: RequireRead,
    delay_ms: int = Query(350, ge=0, le=5000),
) -> StreamingResponse:
    """SSE replay of recorded pilot events. Does not run scanners."""

    async def gen() -> AsyncIterator[bytes]:
        yield b"event: meta\ndata: " + json.dumps(
            {
                "mode": "recorded_pilot_replay",
                "live_scan": False,
                "progress_percent": None,
            }
        ).encode() + b"\n\n"
        for payload in svc.replay_events():
            yield b"event: agent\ndata: " + json.dumps(payload).encode() + b"\n\n"
            if delay_ms:
                await asyncio.sleep(delay_ms / 1000.0)
        yield b"event: done\ndata: " + json.dumps({"ok": True}).encode() + b"\n\n"

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )


@router.post("/assessment/prepare")
def assessment_prepare(_auth: RequireRead) -> dict[str, Any]:
    return svc.prepare_assessment()


@router.post("/assessment/start")
def assessment_start(_auth: RequireRead) -> dict[str, Any]:
    """Explicitly refuse scanner start from the UI."""
    return {
        "ok": False,
        "started": False,
        "error": "scanner_start_forbidden_from_command_center",
        "message": (
            "The Command Center UI must not start scanners. "
            "New real assessments require a separate explicit approval outside this UI task."
        ),
        "prepare": svc.prepare_assessment(),
    }
