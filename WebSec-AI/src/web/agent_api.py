"""Additive API for the passive cybersecurity Tool Agent."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from src.web.auth import RequireDetect, RequireRead

router = APIRouter(prefix="/agent", tags=["agent-v1"])


class AgentRunBody(BaseModel):
    query: str = Field(min_length=1, max_length=8000)
    source_code: str | None = Field(default=None, max_length=200_000)
    passive_job_id: str | None = Field(default=None, max_length=64)
    evidence_json: dict[str, Any] | None = None
    evidence_kind: str = Field(default="assessment", max_length=32)
    generate: bool = False
    max_steps: int = Field(default=6, ge=1, le=12)


@router.get("/status")
def agent_status(_principal: RequireRead) -> dict[str, Any]:
    from research.agent.tools import list_tools

    return {
        "schema_version": "agent_run_v1.0.0",
        "passive_only": True,
        "active_scan": False,
        "tools": list_tools(),
        "endpoints": {
            "run": "POST /api/agent/run",
            "status": "GET /api/agent/status",
        },
    }


@router.post("/run")
def agent_run(body: AgentRunBody, _principal: RequireDetect) -> dict[str, Any]:
    from research.agent.loop import run_agent

    query = (body.query or "").strip()
    if not query:
        raise HTTPException(status_code=400, detail={"error": "empty_query", "message": "query is required."})

    run = run_agent(
        query,
        source_code=body.source_code,
        passive_job_id=body.passive_job_id,
        evidence=body.evidence_json,
        evidence_kind=body.evidence_kind,
        max_steps=body.max_steps,
        generate_narrative=bool(body.generate),
    )
    return run.model_dump()
