"""Additive FastAPI routes for Task 6.26 foundation (dry-run / registry / plans)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from research.agent.foundation.orchestrator import get_orchestrator
from research.agent.foundation.planner import StructuredToolPlanner
from research.agent.foundation.registry import get_default_registry
from research.agent.foundation.schemas import PlanStep, ToolPlan

router = APIRouter(prefix="/agent/foundation", tags=["agent-foundation-6.26"])


class PlanBody(BaseModel):
    query: str = Field(..., min_length=1, max_length=8000)
    assessment_goal: str | None = Field(default=None, max_length=2000)
    force_tools: list[dict[str, Any]] | None = None


class DryRunBody(BaseModel):
    query: str = Field(..., min_length=1, max_length=8000)
    assessment_goal: str | None = None
    force_tools: list[dict[str, Any]] | None = None
    force_live: bool = False  # still blocked for active tools


class ValidatePlanBody(BaseModel):
    plan: dict[str, Any]


@router.get("/registry")
def foundation_registry() -> dict[str, Any]:
    reg = get_default_registry()
    return {
        "ok": True,
        "schema_version": "tool_registry_v1.0.0",
        "summary": reg.status_summary(),
        "tools": reg.list_tools(),
        "safety": {
            "active_scan_live": False,
            "task_6_6_authorization": "deferred",
            "arbitrary_shell": False,
            "llm_cannot_exec_shell": True,
        },
    }


@router.post("/plan")
def foundation_plan(body: PlanBody) -> dict[str, Any]:
    planner = StructuredToolPlanner()
    plan = planner.plan(
        body.query.strip(),
        force_tools=body.force_tools,
        assessment_goal=body.assessment_goal,
    )
    return {"ok": not plan.rejected, "plan": plan.model_dump()}


@router.post("/plan/validate")
def foundation_validate_plan(body: ValidatePlanBody) -> dict[str, Any]:
    planner = StructuredToolPlanner()
    try:
        plan = ToolPlan.model_validate(body.plan)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail={"error": "invalid_plan", "message": str(exc)}) from exc
    out = planner.validate_plan(plan)
    return {"ok": not out.rejected, "plan": out.model_dump()}


@router.post("/dry-run")
def foundation_dry_run(body: DryRunBody) -> dict[str, Any]:
    orch = get_orchestrator()
    planner = StructuredToolPlanner()
    plan = planner.plan(
        body.query.strip(),
        force_tools=body.force_tools,
        assessment_goal=body.assessment_goal,
    )
    result = orch.run_dry(body.query.strip(), plan=plan, force_live=bool(body.force_live))
    return {
        "ok": result.get("ok", True),
        "note": "Dry-run / read-only foundation execution. Not a live pentest.",
        "force_live_requested": bool(body.force_live),
        "active_still_blocked": True,
        "session": result,
    }


@router.get("/session/{assessment_id}")
def foundation_session(assessment_id: str) -> dict[str, Any]:
    return get_orchestrator().get_status(assessment_id)


@router.post("/session/{assessment_id}/cancel")
def foundation_cancel(assessment_id: str) -> dict[str, Any]:
    return get_orchestrator().cancel(assessment_id)


@router.get("/session/{assessment_id}/findings")
def foundation_findings(assessment_id: str) -> dict[str, Any]:
    st = get_orchestrator().get_status(assessment_id)
    if not st.get("ok"):
        raise HTTPException(status_code=404, detail=st)
    report = st.get("report") or {}
    return {
        "ok": True,
        "assessment_id": assessment_id,
        "findings": report.get("findings") or [],
        "distinctions": report.get("distinctions") or {},
    }


@router.get("/session/{assessment_id}/audit")
def foundation_audit(assessment_id: str) -> dict[str, Any]:
    st = get_orchestrator().get_status(assessment_id)
    if not st.get("ok"):
        raise HTTPException(status_code=404, detail=st)
    return {"ok": True, "assessment_id": assessment_id, "audit_events": st.get("audit_events") or []}
