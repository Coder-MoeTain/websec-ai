"""Live assessment session APIs for Command Center.

Does not grant authorization. Scanner/GPU execution gated by env flags.
Historical Phase 8 pilot data is never mixed into live session event logs.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, AsyncIterator

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, Field

from research.authorization_v1.schema import AgentAuthorization
from research.phase8_command_center_v1 import live_orchestrator as orch
from research.phase8_command_center_v1.live_session import (
    STORE,
    default_web_lab_authorization,
    live_infer_gate_open,
    live_scan_gate_open,
)
from src.web.auth import RequireRead
from src.web.command_center.live_policy import (
    default_lab_target_url,
    policy_snapshot_for_api,
    set_live_infer_gate,
)

router = APIRouter(prefix="/research/command-center/live", tags=["phase8-command-center-live"])


class CreateSessionBody(BaseModel):
    target_url: str = Field(default_factory=default_lab_target_url, max_length=500)
    objective: str = Field(
        default="Passive authorized assessment of local vulnerable lab",
        min_length=3,
        max_length=2000,
    )
    user_approval_ref: str = Field(min_length=3, max_length=200)
    user_approval_provenance: dict[str, Any] | None = None


class BindAuthBody(BaseModel):
    """User-issued AgentAuthorization. LLM-issued tokens are rejected."""

    authorization: dict[str, Any] | None = None
    use_default_lab_template: bool = False
    allow_real_scanner_execution: bool = False
    approval_ref: str | None = None


class StartBody(BaseModel):
    seed_decision: dict[str, Any] | None = None
    run_async: bool = False
    # When true: run Phase 10 unified agentic runtime (FROZEN planner + OODA)
    agentic: bool = False


class ValidateProposalBody(BaseModel):
    decision: dict[str, Any]


class RecheckBody(BaseModel):
    """Agent/operator recheck of a finding with an authorized lab tool."""

    finding_id: str | None = None
    tool_id: str | None = Field(
        default="nuclei_scan",
        description="nmap_scan | zap_passive_or_active | nuclei_scan",
    )
    run_async: bool = True


def _sess(session_id: str):
    s = STORE.get(session_id)
    if not s:
        raise HTTPException(status_code=404, detail={"error": "session_not_found"})
    return s


class GatesUpdateBody(BaseModel):
    """Operator gate update from Settings. Does not start GPU or scanners."""

    allow_live_infer: bool | None = None


@router.get("/gates")
def gates(_auth: RequireRead) -> dict[str, Any]:
    policy = policy_snapshot_for_api()
    prod = bool(policy.get("production_mode"))
    scan_open = live_scan_gate_open()
    if prod:
        note = (
            "WEBSEC_PRODUCTION=1 — fail-closed: LIVE scan and GPU infer are forced OFF. "
            "Not a production-autonomy claim; clears when production mode is unset and "
            "lab gates are explicitly re-opened. Authorization_v1 is still required for any live work."
        )
    elif scan_open:
        note = (
            "Live scanner feature is OPEN for the local lab. "
            "GPU live inference defaults OFF until enabled in Settings (or WEBSEC_CC_ALLOW_LIVE_INFER=1). "
            "Opening the gate does not start GPU work by itself and does not authorize scanners — "
            "a fresh session-bound authorization_v1 is still required. "
            "Immediate disable: WEBSEC_CC_ALLOW_LIVE_SCAN=0 or WEBSEC_PRODUCTION=1."
        )
    else:
        note = (
            "Live scanner feature is CLOSED. "
            "GPU live inference remains OFF unless explicitly enabled. "
            "Lab enable: WEBSEC_CC_ALLOW_LIVE_SCAN=1 (never for unbounded/internet targets)."
        )
    return {
        "live_scan_gate_open": scan_open,
        "live_infer_gate_open": live_infer_gate_open(),
        "production_mode": prod,
        "policy": policy,
        "infer_toggle_writable": not prod,
        "note": note,
    }


@router.post("/gates")
def update_gates(body: GatesUpdateBody, _auth: RequireRead) -> dict[str, Any]:
    """Toggle GPU live-inference feature gate (Settings). Read-only for scan gate."""
    from src.web.command_center.live_policy import get_live_policy

    if get_live_policy().get("production_mode"):
        raise HTTPException(
            status_code=403,
            detail={
                "error": "production_mode_fail_closed",
                "message": "WEBSEC_PRODUCTION=1 blocks gate changes. Unset production mode first.",
            },
        )
    if body.allow_live_infer is None:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "no_gate_change",
                "message": "Provide allow_live_infer true|false. Live scan remains env/YAML only.",
            },
        )
    try:
        snap = set_live_infer_gate(bool(body.allow_live_infer), source="settings_ui")
    except RuntimeError as exc:
        raise HTTPException(
            status_code=403,
            detail={"error": "production_mode_fail_closed", "message": str(exc)},
        ) from exc
    return {
        "ok": True,
        "live_scan_gate_open": live_scan_gate_open(),
        "live_infer_gate_open": live_infer_gate_open(),
        "production_mode": bool(snap.get("production_mode")),
        "infer_toggle_writable": not bool(snap.get("production_mode")),
        "policy": snap,
        "note": (
            "GPU live inference gate updated for this API process. "
            "Does not start inference or scanners. Restart clears process env unless set in the shell."
        ),
    }


@router.post("/sessions")
def create_session(body: CreateSessionBody, _auth: RequireRead) -> dict[str, Any]:
    target = body.target_url.strip().rstrip("/")
    allowed = default_lab_target_url().rstrip("/")
    # Fail closed: only exact default lab URL accepted for live CC sessions
    if target != allowed:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "target_out_of_live_pilot_scope",
                "message": f"Only {allowed} is accepted for live Command Center sessions.",
                "target": target,
            },
        )
    sess = STORE.create(
        target_url=target,
        objective=body.objective,
        user_approval_ref=body.user_approval_ref,
        user_approval_provenance=body.user_approval_provenance,
    )
    return {"ok": True, "session": sess.to_status()}


@router.get("/sessions")
def list_sessions(_auth: RequireRead) -> dict[str, Any]:
    return {"sessions": STORE.list_sessions()}


@router.get("/sessions/{session_id}")
def get_session(session_id: str, _auth: RequireRead) -> dict[str, Any]:
    return {"session": _sess(session_id).to_status()}


@router.post("/sessions/{session_id}/authorize")
def bind_authorization(session_id: str, body: BindAuthBody, _auth: RequireRead) -> dict[str, Any]:
    sess = _sess(session_id)
    if body.use_default_lab_template:
        auth = default_web_lab_authorization(
            session_id=sess.session_id,
            approval_ref=body.approval_ref or sess.user_approval_ref,
            target_url=sess.target_url,
            allow_real_scanner_execution=body.allow_real_scanner_execution,
        )
    elif body.authorization:
        try:
            auth = AgentAuthorization.model_validate(body.authorization)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=400, detail={"error": "invalid_authorization", "message": str(exc)}) from exc
    else:
        raise HTTPException(status_code=400, detail={"error": "authorization_required"})
    result = orch.bind_authorization(sess, auth)
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result)
    return result


@router.post("/sessions/{session_id}/validate-proposal")
def validate_proposal(session_id: str, body: ValidateProposalBody, _auth: RequireRead) -> dict[str, Any]:
    sess = _sess(session_id)
    return orch.validate_proposal_payload(sess, body.decision)


@router.post("/sessions/{session_id}/start")
def start_session(session_id: str, body: StartBody, _auth: RequireRead) -> dict[str, Any]:
    sess = _sess(session_id)
    if sess.status in {"RUNNING"}:
        raise HTTPException(status_code=409, detail={"error": "already_running"})
    if body.agentic:
        # Always background the lab cycle so status/event polls stay responsive
        # while Nmap, ZAP, and Nuclei run.
        orch.start_agentic_session_async(sess)
        return {
            "ok": True,
            "started_async": True,
            "mode": "unified_agentic",
            "session": sess.to_status(),
        }
    if body.run_async:
        orch.start_session_async(sess, seed_decision=body.seed_decision)
        return {"ok": True, "started_async": True, "session": sess.to_status()}
    status = orch.run_seeded_validation_cycle(sess, seed_decision=body.seed_decision)
    return {"ok": True, "started_async": False, "session": status}


@router.post("/sessions/{session_id}/cancel")
def cancel_session(session_id: str, _auth: RequireRead) -> dict[str, Any]:
    return {"ok": True, "session": orch.cancel_session(_sess(session_id))}


@router.post("/sessions/{session_id}/recheck")
def recheck_finding(session_id: str, body: RecheckBody, _auth: RequireRead) -> dict[str, Any]:
    """Drive an authorized lab tool to recheck a finding. Never auto-CONFIRMED."""
    sess = _sess(session_id)
    if sess.status in {"RUNNING"}:
        raise HTTPException(status_code=409, detail={"error": "already_running"})
    if body.run_async:
        orch.start_recheck_async(
            sess,
            finding_id=body.finding_id,
            tool_id=body.tool_id,
        )
        return {
            "ok": True,
            "started_async": True,
            "mode": "finding_recheck",
            "finding_id": body.finding_id,
            "tool_id": body.tool_id,
            "session": sess.to_status(),
        }
    result = orch.run_finding_recheck(
        sess,
        finding_id=body.finding_id,
        tool_id=body.tool_id,
    )
    if not result.get("ok", True) and result.get("error"):
        raise HTTPException(status_code=400, detail=result)
    return result


@router.get("/sessions/{session_id}/events")
def list_events(
    session_id: str,
    _auth: RequireRead,
    since_seq: int = Query(0, ge=0),
) -> dict[str, Any]:
    sess = _sess(session_id)
    events = [e.model_dump() for e in sess.events_since(since_seq)]
    return {"session_id": session_id, "since_seq": since_seq, "events": events, "mode": "LIVE_SESSION"}


@router.get("/sessions/{session_id}/events/stream")
async def stream_events(
    session_id: str,
    _auth: RequireRead,
    since_seq: int = Query(0, ge=0),
    poll_ms: int = Query(250, ge=50, le=2000),
) -> StreamingResponse:
    sess = _sess(session_id)

    async def gen() -> AsyncIterator[bytes]:
        cursor = since_seq
        yield b"event: meta\ndata: " + json.dumps(
            {
                "mode": "LIVE_SESSION",
                "session_id": session_id,
                "recorded": False,
                "live_scan": True,
                "progress_percent": None,
            }
        ).encode() + b"\n\n"
        idle_rounds = 0
        while True:
            batch = sess.events_since(cursor)
            for ev in batch:
                cursor = ev.seq
                idle_rounds = 0
                yield b"event: live\ndata: " + json.dumps(ev.model_dump()).encode() + b"\n\n"
                if ev.event_type in {"assessment.completed", "assessment.cancelled"}:
                    yield b"event: done\ndata: " + json.dumps({"ok": True, "seq": cursor}).encode() + b"\n\n"
                    return
            idle_rounds += 1
            if idle_rounds > 1200:  # ~5 min at 250ms
                yield b"event: timeout\ndata: " + json.dumps({"ok": False, "seq": cursor}).encode() + b"\n\n"
                return
            await asyncio.sleep(poll_ms / 1000.0)

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no", "X-Session-Id": session_id},
    )


@router.get("/sessions/{session_id}/executions")
def list_executions(session_id: str, _auth: RequireRead) -> dict[str, Any]:
    sess = _sess(session_id)
    items = []
    for rec in sess.executions.values():
        items.append(
            {
                "execution_id": rec.execution_id,
                "tool_id": rec.tool_id,
                "status": rec.status,
                "exit_code": rec.exit_code,
                "version": rec.version,
                "observation_id": rec.observation_id,
                "artifact_sha256": rec.artifact_sha256,
                "started_at": rec.started_at,
                "completed_at": rec.completed_at,
                "is_mock": rec.is_mock,
                "argv": rec.argv,
            }
        )
    return {"executions": items}


@router.get("/sessions/{session_id}/executions/{execution_id}/stdout")
def execution_stdout(session_id: str, execution_id: str, _auth: RequireRead) -> Response:
    sess = _sess(session_id)
    rec = sess.executions.get(execution_id)
    if not rec:
        raise HTTPException(status_code=404, detail={"error": "execution_not_found"})
    return Response(
        content=rec.stdout,
        media_type="text/plain; charset=utf-8",
        headers={
            "X-Execution-Id": execution_id,
            "X-Tool-Id": rec.tool_id,
            "X-Session-Id": session_id,
            "Cache-Control": "no-store",
        },
    )


@router.get("/sessions/{session_id}/findings")
def session_findings(session_id: str, _auth: RequireRead) -> dict[str, Any]:
    sess = _sess(session_id)
    return {"findings": sess.findings, "confirmed": 0}


@router.get("/sessions/{session_id}/evidence-graph")
def session_evidence(session_id: str, _auth: RequireRead) -> dict[str, Any]:
    sess = _sess(session_id)
    return {"nodes": sess.evidence_nodes, "edges": sess.evidence_edges, "mode": "LIVE_SESSION"}
