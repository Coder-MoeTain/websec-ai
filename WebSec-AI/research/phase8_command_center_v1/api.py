"""Read-only FastAPI routes for Phase 8 Command Center UI."""

from __future__ import annotations

import asyncio
import json
from typing import Any, AsyncIterator

from fastapi import APIRouter, Body, HTTPException, Query
from fastapi.responses import FileResponse, Response, StreamingResponse

from research.phase8_command_center_v1 import engagement_views as views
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


@router.get("/tools/{tool_id}")
def tool_detail(tool_id: str, _auth: RequireRead) -> dict[str, Any]:
    pack = views.tool_detail(tool_id)
    if not pack:
        raise HTTPException(status_code=404, detail={"error": "tool_not_found"})
    return pack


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


@router.get("/findings/stats")
def findings_stats(_auth: RequireRead) -> dict[str, Any]:
    return views.findings_stats()


@router.get("/findings/groups")
def findings_groups(_auth: RequireRead) -> dict[str, Any]:
    return views.findings_groups()


@router.get("/findings/asset-tree")
def findings_asset_tree(_auth: RequireRead) -> dict[str, Any]:
    return views.findings_asset_tree()


@router.get("/findings/export")
def findings_export(
    _auth: RequireRead,
    format: str = Query("json", max_length=16),
) -> dict[str, Any]:
    return views.findings_export(format)


@router.get("/findings/retests/active")
def findings_retests_active(_auth: RequireRead) -> dict[str, Any]:
    return views.active_finding_retests()


@router.get("/findings/item/{finding_id}")
def finding_detail(finding_id: str, _auth: RequireRead) -> dict[str, Any]:
    pack = views.finding_by_id(finding_id)
    if not pack:
        raise HTTPException(status_code=404, detail={"error": "finding_not_found"})
    return pack


@router.get("/findings/item/{finding_id}/lineage")
def finding_lineage(finding_id: str, _auth: RequireRead) -> dict[str, Any]:
    pack = views.finding_by_id(finding_id)
    if not pack:
        raise HTTPException(status_code=404, detail={"error": "finding_not_found"})
    return pack["lineage"]


@router.get("/findings/item/{finding_id}/retests")
def finding_retests(finding_id: str, _auth: RequireRead) -> dict[str, Any]:
    pack = views.finding_by_id(finding_id)
    if not pack:
        raise HTTPException(status_code=404, detail={"error": "finding_not_found"})
    return views.finding_retests(finding_id)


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


@router.get("/workspace")
def workspace(_auth: RequireRead) -> dict[str, Any]:
    """Read-only listing of recorded lab workspace files."""
    return svc.workspace_pack()


@router.get("/workspace/list")
def workspace_list(
    _auth: RequireRead,
    path: str = Query("", max_length=400),
) -> dict[str, Any]:
    """Read-only directory listing. Upload, edit, and delete stay disabled."""
    try:
        return svc.workspace_list(path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail={"error": str(exc)}) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail={"error": "workspace_dir_not_found"}) from exc


@router.get("/workspace/read")
def workspace_read(
    _auth: RequireRead,
    path: str = Query(..., min_length=1, max_length=400),
) -> dict[str, Any]:
    try:
        return svc.workspace_read(path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail={"error": str(exc)}) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail={"error": "workspace_file_not_found"}) from exc


@router.get("/workspace/download")
def workspace_download(
    _auth: RequireRead,
    path: str = Query(..., min_length=1, max_length=400),
) -> FileResponse:
    try:
        target = svc.workspace_target(path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail={"error": str(exc)}) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail={"error": "workspace_file_not_found"}) from exc
    return FileResponse(
        path=target,
        filename=target.name,
        media_type="application/octet-stream",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/stats")
def stats(_auth: RequireRead) -> dict[str, Any]:
    return views.stats_pack()


@router.get("/tasks")
def tasks(_auth: RequireRead) -> dict[str, Any]:
    return views.tasks_pack()


@router.get("/tasks/{task_id}")
def task_detail(task_id: str, _auth: RequireRead) -> dict[str, Any]:
    pack = views.task_detail(task_id)
    if not pack:
        raise HTTPException(status_code=404, detail={"error": "task_not_found"})
    return pack


@router.get("/tasks/{task_id}/coverage")
def task_coverage(task_id: str, _auth: RequireRead) -> dict[str, Any]:
    pack = views.task_detail(task_id)
    if not pack:
        raise HTTPException(status_code=404, detail={"error": "task_not_found"})
    return views.coverage_pack()


@router.get("/tasks/{task_id}/coverage-graph")
def task_coverage_graph(task_id: str, _auth: RequireRead) -> dict[str, Any]:
    pack = views.task_detail(task_id)
    if not pack:
        raise HTTPException(status_code=404, detail={"error": "task_not_found"})
    return views.coverage_graph()


@router.get("/tasks/{task_id}/scope")
def task_scope(task_id: str, _auth: RequireRead) -> dict[str, Any]:
    pack = views.task_scope(task_id)
    if not pack:
        raise HTTPException(status_code=404, detail={"error": "task_not_found"})
    return pack


@router.get("/tasks/{task_id}/goals")
def task_goals(task_id: str, _auth: RequireRead) -> dict[str, Any]:
    pack = views.task_goals(task_id)
    if not pack:
        raise HTTPException(status_code=404, detail={"error": "task_not_found"})
    return pack


@router.get("/tasks/{task_id}/constraints")
def task_constraints(task_id: str, _auth: RequireRead) -> dict[str, Any]:
    pack = views.task_constraints(task_id)
    if not pack:
        raise HTTPException(status_code=404, detail={"error": "task_not_found"})
    return pack


@router.get("/tasks/{task_id}/outcome")
def task_outcome(task_id: str, _auth: RequireRead) -> dict[str, Any]:
    pack = views.task_outcome(task_id)
    if not pack:
        raise HTTPException(status_code=404, detail={"error": "task_not_found"})
    return pack


@router.get("/tasks/{task_id}/sessions")
def task_sessions(task_id: str, _auth: RequireRead) -> dict[str, Any]:
    pack = views.task_sessions(task_id)
    if not pack:
        raise HTTPException(status_code=404, detail={"error": "task_not_found"})
    return pack


@router.get("/tasks/{task_id}/asset-refs")
def task_asset_refs(task_id: str, _auth: RequireRead) -> dict[str, Any]:
    pack = views.task_asset_refs(task_id)
    if not pack:
        raise HTTPException(status_code=404, detail={"error": "task_not_found"})
    return pack


@router.get("/tasks/{task_id}/retests")
def task_retests(task_id: str, _auth: RequireRead) -> dict[str, Any]:
    pack = views.task_detail(task_id)
    if not pack:
        raise HTTPException(status_code=404, detail={"error": "task_not_found"})
    return views.all_finding_retests()


@router.get("/assets")
def assets(_auth: RequireRead) -> dict[str, Any]:
    return views.assets_pack()


@router.get("/assets/counts")
def assets_counts(_auth: RequireRead) -> dict[str, Any]:
    return views.assets_counts()


@router.get("/assets/detail")
def assets_detail(
    _auth: RequireRead,
    asset: str = Query(..., min_length=1, max_length=400),
) -> dict[str, Any]:
    return views.asset_detail(asset)


@router.get("/coverage")
def coverage(_auth: RequireRead) -> dict[str, Any]:
    return views.coverage_pack()


@router.get("/commands")
def commands(
    _auth: RequireRead,
    q: str = Query("", max_length=200),
    tool_id: str = Query("", max_length=80),
) -> dict[str, Any]:
    return views.commands_pack(query=q, tool_id=tool_id)


@router.get("/commands/stats")
def commands_stats(_auth: RequireRead) -> dict[str, Any]:
    return views.commands_stats()


@router.get("/llm/records")
def llm_records(
    _auth: RequireRead,
    q: str = Query("", max_length=200),
) -> dict[str, Any]:
    return views.llm_records_pack(query=q)


@router.get("/llm/context/summary")
def llm_context_summary(_auth: RequireRead) -> dict[str, Any]:
    return views.llm_context_summary()


@router.get("/llm/records/by-model")
def llm_records_by_model(_auth: RequireRead) -> dict[str, Any]:
    return views.llm_records_by_model()


@router.get("/llm/records/{record_id}")
def llm_record_detail(record_id: str, _auth: RequireRead) -> dict[str, Any]:
    pack = views.llm_record_detail(record_id)
    if not pack:
        raise HTTPException(status_code=404, detail={"error": "llm_record_not_found"})
    return pack


@router.get("/logs")
def logs(
    _auth: RequireRead,
    q: str = Query("", max_length=200),
    klass: str = Query("", max_length=80),
) -> dict[str, Any]:
    return views.logs_pack(query=q, klass=klass)


@router.get("/logs/history")
def logs_history(
    _auth: RequireRead,
    q: str = Query("", max_length=200),
    klass: str = Query("", max_length=80),
    limit: int = Query(80, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    return views.logs_history(query=q, klass=klass, limit=limit, offset=offset)


@router.get("/logs/stream")
async def logs_stream(
    _auth: RequireRead,
    delay_ms: int = Query(200, ge=0, le=5000),
) -> StreamingResponse:
    """SSE replay of recorded activity-log events. Does not capture traffic."""

    async def gen() -> AsyncIterator[bytes]:
        yield b"event: meta\ndata: " + json.dumps(
            {"mode": "recorded_activity_log", "live_scan": False, "intercept": False}
        ).encode() + b"\n\n"
        for payload in views.logs_pack().get("events") or []:
            yield b"event: log\ndata: " + json.dumps(payload).encode() + b"\n\n"
            if delay_ms:
                await asyncio.sleep(delay_ms / 1000.0)
        yield b"event: done\ndata: " + json.dumps({"ok": True}).encode() + b"\n\n"

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )


@router.get("/notifications")
def notifications(_auth: RequireRead) -> dict[str, Any]:
    return views.notifications_pack()


@router.get("/notify/meta")
def notify_meta(_auth: RequireRead) -> dict[str, Any]:
    return views.notify_meta()


@router.get("/search")
def search(
    _auth: RequireRead,
    q: str = Query("", max_length=200),
) -> dict[str, Any]:
    return views.search_pack(q)


@router.get("/activity-log")
def activity_log(_auth: RequireRead) -> dict[str, Any]:
    """Read-only AI Agent Activity Log from sealed Phase 8 pilot records."""
    return svc.activity_log_pack()


@router.get("/activity/{seq}")
def activity_detail(seq: int, _auth: RequireRead) -> dict[str, Any]:
    pack = views.activity_detail(seq)
    if not pack:
        raise HTTPException(status_code=404, detail={"error": "activity_not_found"})
    return pack


@router.get("/audit")
def audit(_auth: RequireRead) -> dict[str, Any]:
    return views.audit_pack()


@router.get("/report")
def report(_auth: RequireRead) -> dict[str, Any]:
    return views.report_pack()


@router.get("/chat/mentions")
def chat_mentions(
    _auth: RequireRead,
    q: str = Query("", max_length=200),
) -> dict[str, Any]:
    return views.chat_mentions(q)


@router.get("/conversations")
def conversations(_auth: RequireRead) -> dict[str, Any]:
    return views.conversations_pack()


@router.get("/agents")
def agents(_auth: RequireRead) -> dict[str, Any]:
    return views.agents_catalog()


@router.get("/agents/{key}")
def agent_detail(key: str, _auth: RequireRead) -> dict[str, Any]:
    pack = views.agent_detail(key)
    if not pack:
        raise HTTPException(status_code=404, detail={"error": "agent_not_found"})
    return pack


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
