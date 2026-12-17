"""Research-only Threat Intelligence HTTP API.

Mount under /api/threat-intel. Not wired into production agent tools.
Ingest requires evaluate capability (or open-access local research mode).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from research.threat_intel_incremental_v1.agent_prototype import assess
from research.threat_intel_incremental_v1.paths import RESEARCH_INDEX
from research.threat_intel_incremental_v1.pipeline import run_ingest
from research.threat_intel_incremental_v1.schemas import IngestRequest, RetrieveRequest
from research.threat_intel_incremental_v1.store import list_current_records, load_current, retrieve
from src.web.auth import RequireEvaluate, RequireRead, production_mode

router = APIRouter(prefix="/threat-intel", tags=["threat-intel-research"])


def _enabled() -> bool:
    # Always available as research routes when mounted; refuse live ingest in production unless flagged.
    return True


def _base_dir() -> Path:
    override = os.environ.get("WEBSEC_TI_INDEX", "").strip()
    return Path(override) if override else RESEARCH_INDEX


class AssessBody(BaseModel):
    query: str = Field(..., min_length=1, max_length=20_000)
    product: str | None = None
    version: str | None = None
    use_llm: bool = False


@router.get("/status")
def status(_auth: RequireRead) -> dict[str, Any]:
    base = _base_dir()
    records = list_current_records(base=base) if (base / "records").exists() else []
    by_status: dict[str, int] = {}
    for r in records:
        by_status[r.validation_status] = by_status.get(r.validation_status, 0) + 1
    return {
        "research_only": True,
        "enabled": _enabled(),
        "index_dir": str(base),
        "n_current_records": len(records),
        "validation_status_counts": by_status,
        "production_rag_v1_untouched": True,
        "default_agent_behavior_unchanged": True,
        "live_network_default": False,
        "production_mode": production_mode(),
    }


@router.post("/ingest")
def ingest(body: IngestRequest, _auth: RequireEvaluate) -> dict[str, Any]:
    """Protected ingest. Live network requires use_live_network=true and is blocked in production unless allowed."""
    if body.use_live_network and production_mode():
        allow = os.environ.get("WEBSEC_TI_ALLOW_LIVE_INGEST", "").strip().lower() in {"1", "true", "yes"}
        if not allow:
            raise HTTPException(
                status_code=403,
                detail={
                    "error": "live_ingest_blocked",
                    "message": "Live TI ingest blocked in production without WEBSEC_TI_ALLOW_LIVE_INGEST=1",
                },
            )
    return run_ingest(
        sources=body.sources,
        cve_ids=body.cve_ids,
        since_modified=body.since_modified,
        max_results=body.max_results,
        use_live_network=body.use_live_network,
        dry_run=body.dry_run,
        base=_base_dir(),
    )


@router.get("/records/{record_id}")
def get_record(record_id: str, _auth: RequireRead) -> dict[str, Any]:
    rec = load_current(record_id, base=_base_dir())
    if rec is None:
        raise HTTPException(status_code=404, detail={"error": "not_found", "id": record_id})
    return rec.model_dump()


@router.get("/changes")
def changes(_auth: RequireRead, limit: int = 100) -> dict[str, Any]:
    _ = _auth
    path = _base_dir() / "audit" / "events.jsonl"
    if not path.exists():
        return {"n": 0, "events": []}
    lines = path.read_text(encoding="utf-8").splitlines()
    events = []
    for line in lines[-limit:]:
        if line.strip():
            import json

            events.append(json.loads(line))
    return {"n": len(events), "events": events}


@router.post("/retrieve")
def retrieve_endpoint(body: RetrieveRequest, _auth: RequireRead) -> dict[str, Any]:
    return retrieve(
        body.query,
        top_k=body.top_k,
        include_non_validated=body.include_non_validated,
        cve_id=body.cve_id,
        product=body.product,
        cwe_id=body.cwe_id,
        base=_base_dir(),
    )


@router.get("/audit")
def audit(_auth: RequireEvaluate, limit: int = 200) -> dict[str, Any]:
    _ = _auth
    path = _base_dir() / "audit" / "events.jsonl"
    if not path.exists():
        return {"n": 0, "events": []}
    import json

    lines = path.read_text(encoding="utf-8").splitlines()
    events = [json.loads(line) for line in lines[-limit:] if line.strip()]
    return {"n": len(events), "events": events}


@router.post("/assess")
def assess_endpoint(body: AssessBody, _auth: RequireRead) -> dict[str, Any]:
    """Experimental assessment path — not default agent behavior."""
    return assess(
        body.query,
        product=body.product,
        version=body.version,
        use_llm=body.use_llm,
        base=_base_dir(),
    )
