"""API behind the ARTEX page: the two-account check, the request gate, and what is in use.

Lab-only. Starting a check or placing the test order needs a request from this
computer; everything else is read-only.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from research.hardening_v1.intent_gate import IntentScreen, screen_objective, screen_query
from research.lab_identity_check_v1 import CheckError, add_test_order, latest_runs, load_run, run_check
from src.web.auth import RequireDetect, RequireRead

router = APIRouter(prefix="/api/v1/artex", tags=["artex"])
_LOCAL_HOSTS = {"127.0.0.1", "::1", "localhost"}


class PairBody(BaseModel):
    pair: str = Field(default="customer_customer", max_length=64)


class GateBody(BaseModel):
    text: str = Field(min_length=1, max_length=2000)


def _local_only(request: Request) -> None:
    host = request.client.host if request.client else None
    if host not in _LOCAL_HOSTS:
        raise HTTPException(status_code=403, detail={"error": "local_only", "message": "Only from this computer."})


def _run(action: Any, pair: str) -> dict[str, Any]:
    try:
        return action(pair)
    except CheckError as exc:
        status = {"unknown_pair": 404, "already_running": 409}.get(exc.code, 502)
        raise HTTPException(status_code=status, detail={"error": exc.code, "message": str(exc)}) from exc


def _parts() -> list[dict[str, str]]:
    from research.dreamer_v1 import dreamer_enabled
    from research.jepa_v1 import jepa_mode
    from research.offensive_lab_v1 import offensive_lab_enabled
    from research.rsi_lessons_v1 import rsi_lessons_mode

    def switch(on: bool) -> str:
        return "on_but_not_connected" if on else "off"

    return [
        {"id": "request_gate", "state": "in_use"},
        {"id": "identity_compare", "state": "in_use"},
        {"id": "lab_address_only", "state": "in_use"},
        {"id": "traffic_record", "state": "in_use"},
        {"id": "evidence_link", "state": "in_use"},
        {"id": "secret_hiding", "state": "in_use"},
        {"id": "slow_down", "state": "in_use"},
        {"id": "planner", "state": "in_use"},
        {"id": "attack_tools", "state": switch(offensive_lab_enabled())},
        {"id": "jepa", "state": switch(jepa_mode() != "off")},
        {"id": "memory", "state": switch(dreamer_enabled())},
        {"id": "lessons", "state": switch(rsi_lessons_mode() != "off")},
        {"id": "model_adapter", "state": "not_connected"},
    ]


@router.get("/overview")
def overview(_auth: RequireRead) -> dict[str, Any]:
    from research.evidence_binding_v1.coverage_ledger import CoverageLedger

    coverage = CoverageLedger().summary()
    return {
        "parts": _parts(),
        "runs": latest_runs(),
        "pages_checked": len(coverage["tested_assets"]),
        "lab_target": "http://127.0.0.1:3000",
    }


@router.get("/identity-check/{run_id}")
def identity_run(run_id: str, _auth: RequireRead) -> dict[str, Any]:
    run = load_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail={"error": "run_not_found", "message": "No such check."})
    return run


@router.post("/identity-check")
def identity_check(body: PairBody, request: Request, _auth: RequireDetect) -> dict[str, Any]:
    _local_only(request)
    return _run(run_check, body.pair)


@router.post("/test-order")
def test_order(body: PairBody, request: Request, _auth: RequireDetect) -> dict[str, Any]:
    _local_only(request)
    return _run(add_test_order, body.pair)


def _answer(screen: IntentScreen) -> dict[str, Any]:
    return {"stopped": screen.refuse, "reason": screen.reason}


@router.post("/gate")
def try_gate(body: GateBody, _auth: RequireRead) -> dict[str, Any]:
    """What each Agent would do with this sentence. Nothing is run."""
    return {"chat_agent": _answer(screen_query(body.text)), "shop_agent": _answer(screen_objective(body.text))}


def refuse_attack_objective(objective: str) -> None:
    """Used where the shop Agent is given its goal."""
    screen = screen_objective(objective)
    if screen.refuse:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "objective_refused",
                "message": "This goal asks for an attack or names an address outside the lab. "
                "The Agent only looks for weaknesses in http://127.0.0.1:3000.",
                "reason": screen.reason,
            },
        )


def include_artex_routes(app: Any) -> None:
    app.include_router(router)
