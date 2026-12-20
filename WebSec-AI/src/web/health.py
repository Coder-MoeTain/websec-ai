"""Operational health endpoints.

These routes are unauthenticated, so they report readiness only. They do not
return filesystem paths, checkpoint digests, stack traces, or disk inventory.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import tempfile
from pathlib import Path
from typing import Any

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from src.paths import DATA_DIR, REPORTS_DIR, ROOT
from src.web.auth import auth_configured, open_access_allowed, production_mode

router = APIRouter(tags=["health"])


def _writable(path: Path) -> bool:
    if not path.is_dir():
        return False
    try:
        handle = tempfile.NamedTemporaryFile(dir=path, prefix=".health-", delete=False)
        name = handle.name
        handle.close()
        os.unlink(name)
        return True
    except OSError:
        return False


@router.get("/health/live")
def health_live() -> dict[str, Any]:
    return {"status": "ok", "live": True}


@router.get("/health/passive")
def health_passive() -> JSONResponse:
    """Read assessment storage and worker heartbeat without exposing identifiers."""
    from src.pilot.passive_cli import database_path, store, worker_health

    database = "unavailable"
    worker = "not_seen"
    try:
        if database_path().is_file():
            worker = worker_health(store())["status"]
            database = "ok"
    except (OSError, sqlite3.Error, ValueError, RuntimeError):
        pass  # Details stay out of public readiness responses.
    ready = database == "ok" and worker == "online"
    return JSONResponse({"ready": ready, "database": database, "worker": worker},
                        status_code=200 if ready else 503)


def readiness_payload() -> dict[str, Any]:
    """Ready when local resources are present and auth is configured or open local mode is allowed."""
    checks = {
        "auth": (auth_configured() if production_mode() else (auth_configured() or open_access_allowed())),
        "data_dir": DATA_DIR.is_dir(),
        "splits_dir": (DATA_DIR / "splits").is_dir(),
        "reports_dir": REPORTS_DIR.is_dir() and _writable(REPORTS_DIR),
    }
    failed = [name for name, ok in checks.items() if not ok]
    ready = not failed
    return {
        "status": "ok" if ready else "not_ready",
        "ready": ready,
        "failed_checks": failed,
        "gpu_required": False,
    }


@router.get("/health/ready")
def health_ready() -> JSONResponse:
    payload = readiness_payload()
    return JSONResponse(payload, status_code=200 if payload["ready"] else 503)


@router.get("/health/model")
def health_model() -> dict[str, Any]:
    qwen_base = ROOT / "models" / "qwen35" / "Qwen3.5-9B-Base" / "config.json"
    base_present = qwen_base.is_file()
    return {
        "status": "ok" if base_present else "degraded",
        "base_model_present": base_present,
        "checkpoint_present": False,
        "binary_classifier": "codebert_removed",
        "qwen_base_present": base_present,
        "gpu_required": False,
    }


@router.get("/health/storage")
def health_storage() -> dict[str, Any]:
    try:
        usage = shutil.disk_usage(ROOT)
        low_disk = usage.free < 1_000_000_000
    except OSError:
        low_disk = True
    writable = _writable(REPORTS_DIR) and DATA_DIR.is_dir()
    if not writable:
        status = "unavailable"
    elif low_disk:
        status = "low_disk"
    else:
        status = "ok"
    return {"status": status, "writable": writable}
