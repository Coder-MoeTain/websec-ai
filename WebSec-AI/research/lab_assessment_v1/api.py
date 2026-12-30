"""Console endpoint for the lab-assessment pipeline.

Local-only and lab-only. ``POST /api/v1/assessment/run`` takes already-observed
lab exchanges and returns advisory findings (needs_human_confirmation). It is
refused from any non-loopback client. Not mounted by default; attach with
:func:`include_assessment_routes`.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request

from src.web.auth import RequireRead

router = APIRouter(prefix="/api/v1/assessment", tags=["assessment"])

_LOCAL_HOSTS = {"127.0.0.1", "::1", "localhost"}


@router.get("/status")
def assessment_status(_principal: RequireRead) -> dict[str, Any]:
    return {
        "ok": True,
        "lab_target": "http://127.0.0.1:3000",
        "passive": True,
        "note": "POST /run {target, exchanges:[...]} -> advisory findings (needs_human_confirmation)",
    }


@router.post("/run")
def assessment_run(payload: dict[str, Any], request: Request, _principal: RequireRead) -> dict[str, Any]:
    host = request.client.host if request.client else None
    if host not in _LOCAL_HOSTS:
        raise HTTPException(status_code=403, detail={"error": "local_only", "message": "assessment is local-only"})
    exchanges = payload.get("exchanges") or []
    if not isinstance(exchanges, list):
        raise HTTPException(status_code=400, detail={"error": "bad_exchanges", "message": "exchanges must be a list"})
    target = str(payload.get("target") or "http://127.0.0.1:3000")

    from research.lab_assessment_v1 import run_assessment

    return run_assessment(target, exchanges).to_dict()


def include_assessment_routes(app: Any) -> None:
    """Opt-in: attach the assessment router to a FastAPI app."""
    app.include_router(router)
