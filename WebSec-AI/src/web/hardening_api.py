"""Read-only console API surfacing the ARTEX-integration hardening modules.

This router is intentionally *not* mounted by ``app.py`` by default; mount it
explicitly with :func:`include_hardening_routes` when the console should expose
these views. Every route is read-only and guarded by the ``read`` capability,
so enabling it cannot change any state. It exists so the Command Center can show
coverage, authorization decisions, side-questions, egress policy and the JEPA
sidecar status without each feature wiring its own page.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter

from src.web.auth import RequireRead

router = APIRouter(prefix="/api/v1/hardening", tags=["hardening"])


@router.get("/status")
def hardening_status(_principal: RequireRead) -> dict[str, Any]:
    from research.jepa_v1 import MODEL_AVAILABLE, jepa_mode
    from research.offensive_lab_v1 import OFFENSIVE_TOOL_SPECS, offensive_lab_enabled

    return {
        "clusters": {
            "hardening_v1": True,
            "evidence_binding_v1": True,
            "console_hardening_v1": True,
            "ops_safety_v1": True,
            "offensive_lab_v1": True,
            "jepa_v1": True,
            "containment_v1": True,
        },
        "jepa": {"mode": jepa_mode(), "model_available": MODEL_AVAILABLE},
        "offensive_lab": {
            "enabled": offensive_lab_enabled(),
            "tools": sorted(OFFENSIVE_TOOL_SPECS.keys()),
            "note": "disabled by default; lab-only; opt-in + confirmed authorization required",
        },
    }


@router.get("/jepa/status")
def jepa_status(_principal: RequireRead) -> dict[str, Any]:
    from research.jepa_v1 import MODEL_AVAILABLE, jepa_mode

    return {"mode": jepa_mode(), "model_available": MODEL_AVAILABLE, "advisory_only": True}


@router.get("/offensive/status")
def offensive_status(_principal: RequireRead) -> dict[str, Any]:
    from research.offensive_lab_v1 import OFFENSIVE_TOOL_SPECS, offensive_lab_enabled

    return {
        "enabled": offensive_lab_enabled(),
        "default_deny": True,
        "lab_target": "http://127.0.0.1:3000",
        "tools": [
            {"name": s.name, "impact": s.impact, "description": s.description}
            for s in OFFENSIVE_TOOL_SPECS.values()
        ],
    }


@router.get("/containment/policy")
def containment_policy(_principal: RequireRead) -> dict[str, Any]:
    from research.containment_v1 import lab_sandbox_profile

    return lab_sandbox_profile().render_policy()


@router.get("/egress/check")
def egress_check(target: str, _principal: RequireRead) -> dict[str, Any]:
    from research.containment_v1 import check_egress

    return check_egress(target).to_dict()


@router.get("/coverage/summary")
def coverage_summary(_principal: RequireRead) -> dict[str, Any]:
    from research.evidence_binding_v1.coverage_ledger import CoverageLedger

    try:
        return CoverageLedger().summary()
    except Exception:  # noqa: BLE001 - read-only view must never 500
        return {"assets": [], "records": 0}


def include_hardening_routes(app: Any) -> None:
    """Opt-in: attach the hardening router to a FastAPI app."""
    app.include_router(router)
