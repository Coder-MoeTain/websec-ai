"""Research-only HTTP API for Observation Layer (Task 7.2).

Mounted at /api/research/observations*. Not wired into Model Chat or default Agent.
"""

from __future__ import annotations

import base64
import os
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field

from research.observation_layer_v1.paths import default_root
from research.observation_layer_v1.schemas import DualWriteRequest, Provenance, ExecutionStatus
from research.observation_layer_v1.service import ObservationLayerService
from src.web.auth import RequireRead

router = APIRouter(prefix="/research/observations", tags=["observation-layer-research"])


def _svc() -> ObservationLayerService:
    override = os.environ.get("WEBSEC_OBS_ROOT", "").strip()
    root = Path(override) if override else default_root()
    return ObservationLayerService(root)


@router.get("/status")
def status(_auth: RequireRead) -> dict[str, Any]:
    return _svc().status()


class CaptureBody(BaseModel):
    tool_id: str
    assessment_id: str = Field(..., min_length=1, max_length=200)
    arguments: dict[str, Any] = Field(default_factory=dict)


@router.post("/capture")
def capture_tool(body: CaptureBody, _auth: RequireRead) -> dict[str, Any]:
    """Run a live passive/read adapter and dual-write complete output."""
    blocked = {"nmap_scan", "zap_passive_or_active", "nikto_scan", "nuclei_scan", "lynis_audit", "prowler_scan"}
    if body.tool_id in blocked:
        raise HTTPException(status_code=403, detail={"error": "scanner_forbidden", "tool_id": body.tool_id})
    try:
        payload, receipt = _svc().run_and_capture(
            body.tool_id, body.arguments, assessment_id=body.assessment_id
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail={"error": str(exc)}) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail={"error": str(exc)}) from exc
    return {
        "ok": receipt.status.value in {"SUCCESS", "IDEMPOTENT_REPLAY"},
        "receipt": receipt.model_dump(),
        "payload_keys": sorted(payload.keys()) if isinstance(payload, dict) else [],
        "note": "Full payload stored in artifact; not echoed here.",
    }


class StoreBody(BaseModel):
    assessment_id: str
    tool_id: str
    observation_type: str = "generic_tool_result"
    normalized_data: dict[str, Any] = Field(default_factory=dict)
    raw_b64: str
    media_type: str = "application/json"
    producer: str = "api.store"
    idempotency_key: str | None = None
    execution_id: str | None = None
    summary: str | None = None


@router.post("/store")
def store_raw(body: StoreBody, _auth: RequireRead) -> dict[str, Any]:
    try:
        raw = base64.b64decode(body.raw_b64)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail={"error": "invalid_base64"}) from exc
    req = DualWriteRequest(
        assessment_id=body.assessment_id,
        execution_id=body.execution_id,
        tool_id=body.tool_id,
        observation_type=body.observation_type,  # type: ignore[arg-type]
        normalized_data=body.normalized_data,
        raw_bytes=raw,
        media_type=body.media_type,
        provenance=Provenance(producer=body.producer, idempotency_key=body.idempotency_key),
        idempotency_key=body.idempotency_key,
        summary=body.summary,
        execution_status=ExecutionStatus.COMPLETED,
    )
    receipt = _svc().store(req)
    return {"ok": receipt.verified_retrievable, "receipt": receipt.model_dump()}


# --- meta routes BEFORE /{observation_id} to avoid path capture ---


@router.get("/meta/search")
def search(
    _auth: RequireRead,
    assessment_id: str | None = None,
    tool_id: str | None = None,
    observation_type: str | None = None,
    time_from: str | None = None,
    time_to: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    rows = _svc().search_observations(
        assessment_id=assessment_id,
        tool_id=tool_id,
        observation_type=observation_type,
        time_from=time_from,
        time_to=time_to,
        limit=limit,
        offset=offset,
    )
    return {"ok": True, "n": len(rows), "observations": [r.model_dump() for r in rows]}


@router.get("/meta/artifacts")
def list_artifacts(_auth: RequireRead, limit: int = Query(100, ge=1, le=500)) -> dict[str, Any]:
    return {"ok": True, "artifacts": _svc().list_artifact_metadata(limit=limit)}


@router.get("/meta/incomplete")
def list_incomplete(_auth: RequireRead) -> dict[str, Any]:
    return {"ok": True, "incomplete": _svc().list_incomplete()}


@router.post("/meta/reconcile")
def reconcile(_auth: RequireRead) -> dict[str, Any]:
    return {"ok": True, **_svc().reconcile_orphans()}


@router.get("/meta/verify")
def verify_ref(ref: str, _auth: RequireRead) -> dict[str, Any]:
    try:
        return {"ok": True, "verification": _svc().verify_artifact(ref)}
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=404, detail={"error": str(exc)}) from exc


@router.get("/artifact/by-ref")
def get_artifact_by_ref(
    _auth: RequireRead,
    ref: str = Query(..., min_length=8),
    verify: bool = True,
) -> Response:
    try:
        data = _svc().get_artifact_bytes(ref, verify=verify)
        manifest = _svc().artifacts.get_manifest(ref)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=404, detail={"error": str(exc)}) from exc
    return Response(
        content=data,
        media_type=manifest.media_type,
        headers={"X-Artifact-SHA256": manifest.sha256, "X-Artifact-Ref": ref},
    )


@router.get("/{observation_id}")
def get_observation(observation_id: str, _auth: RequireRead) -> dict[str, Any]:
    try:
        obs = _svc().get_observation(observation_id)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=404, detail={"error": str(exc)}) from exc
    return {"ok": True, "observation": obs.model_dump()}


@router.get("/{observation_id}/artifact")
def get_observation_artifact(
    observation_id: str,
    _auth: RequireRead,
    verify: bool = True,
) -> Response:
    try:
        obs, data = _svc().get_artifact_for_observation(observation_id, verify=verify)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=404, detail={"error": str(exc)}) from exc
    media = obs.media_type or "application/octet-stream"
    return Response(
        content=data,
        media_type=media,
        headers={
            "X-Artifact-SHA256": obs.artifact_sha256,
            "X-Artifact-Ref": obs.raw_artifact_ref,
            "X-Observation-Id": obs.observation_id,
        },
    )
