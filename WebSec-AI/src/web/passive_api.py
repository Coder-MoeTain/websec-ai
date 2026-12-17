"""Authenticated access to passive evidence assessment jobs."""

from __future__ import annotations

import json
import re
import sqlite3
from contextlib import contextmanager
from html import escape
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Header, Query, Request, Response
from starlette.concurrency import run_in_threadpool

from src.pilot.passive_jobs import IdempotencyConflict, QueueFull, sqlite_busy
from src.web.auth import Principal, require_capability, safe_client_error
from src.web.redact import redact_absolute_paths

router = APIRouter(prefix="/api/passive", tags=["passive assessment"])
Read = Annotated[Principal, Depends(require_capability("assess_read"))]
Manage = Annotated[Principal, Depends(require_capability("assess_manage"))]
Audit = Annotated[Principal, Depends(require_capability("assess_audit"))]
Format = Literal["json", "html", "md"]
EvidenceKind = Literal["har", "zap", "http", "assessment"]
UPLOAD_LIMIT = 1_000_000


def _store():
    from src.pilot.passive_cli import store

    return store()


@contextmanager
def _db_errors():
    try:
        yield
    except sqlite3.OperationalError as exc:
        if not sqlite_busy(exc):
            raise
        error = safe_client_error("assessment_busy", "Assessment storage is busy. Retry shortly.", status_code=503)
        error.headers = {"Retry-After": "1"}
        raise error from None


def _job(job_id: str) -> dict:
    with _db_errors():
        job = _store().get(job_id) if re.fullmatch(r"[a-f0-9]{32}", job_id) else None
    if job is None:
        raise safe_client_error("not_found", "Assessment job not found.", status_code=404)
    return job


def _mutation(principal: Principal, request: Request, marker: str | None) -> str:
    # Non-simple header prevents form-based cross-site writes in the cookie console.
    if principal.via != "bearer" and (
        marker != "1" or request.headers.get("sec-fetch-site", "").lower() == "cross-site"
    ):
        raise safe_client_error("request_marker_required", "Use the assessment console or a bearer token.",
                                status_code=403)
    return f"{principal.role}:{principal.token_fingerprint}"


@router.get("/jobs")
def jobs(_principal: Read) -> dict:
    from src.pilot.passive_cli import worker_health

    with _db_errors():
        db = _store()
        return {"jobs": db.list(), "worker": worker_health(db)}


@router.post("/jobs/{kind}", status_code=202)
async def upload(
    kind: EvidenceKind, request: Request, principal: Manage,
    x_websec_assessment: Annotated[str | None, Header()] = None,
    idempotency_key: Annotated[str | None, Header()] = None,
    repository: Annotated[str | None, Query(max_length=180, pattern=r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")] = None,
    revision: Annotated[str | None, Query(max_length=96, pattern=r"^[A-Za-z0-9._/-]+$")] = None,
) -> dict:
    from src.pilot.passive import prepare_capture

    actor = _mutation(principal, request, x_websec_assessment)
    if bool(repository) != bool(revision) or (repository and any(p in {".", ".."} for p in repository.split("/"))):
        raise safe_client_error("invalid_source_binding", "Provide a repository identifier and revision together.",
                                status_code=422)
    media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if (media_type not in {"application/json", "application/octet-stream"}
            or request.headers.get("content-encoding", "identity").lower() != "identity"):
        raise safe_client_error("unsupported_media_type", "Upload a JSON evidence file.", status_code=415)
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > UPLOAD_LIMIT:
            raise safe_client_error("upload_too_large", "Evidence exceeds the upload limit.", status_code=413)
        raw.extend(chunk)
    try:
        normalized = await run_in_threadpool(prepare_capture, bytes(raw), kind)
        if repository:
            normalized["source_binding"] = {"repository": repository, "commit": revision,
                                            "provenance": "operator_supplied"}
        with _db_errors():
            return await run_in_threadpool(lambda: _store().submit(normalized, actor, idempotency_key=idempotency_key))
    except IdempotencyConflict:
        raise safe_client_error("submission_conflict", "This submission key already refers to different evidence.",
                                status_code=409) from None
    except QueueFull:
        error = safe_client_error("assessment_queue_full", "The assessment queue is full. Retry later.", status_code=429)
        error.headers = {"Retry-After": "15"}
        raise error from None
    except (ValueError, RecursionError):
        raise safe_client_error("invalid_evidence", "File is not valid for the selected evidence format.",
                                status_code=422) from None


@router.get("/jobs/{job_id}")
def get_job(job_id: str, _principal: Read) -> dict:
    return redact_absolute_paths(_job(job_id))


@router.post("/jobs/{job_id}/cancel")
def cancel_job(
    job_id: str, principal: Manage, request: Request,
    x_websec_assessment: Annotated[str | None, Header()] = None,
) -> dict:
    actor = _mutation(principal, request, x_websec_assessment)
    with _db_errors():
        job = _store().cancel(job_id, actor) if re.fullmatch(r"[a-f0-9]{32}", job_id) else None
    if job is None:
        raise safe_client_error("not_found", "Assessment job not found.", status_code=404)
    return {**job, "external_scan_stopped": False}


@router.get("/audit")
def audit(_principal: Audit, job_id: str | None = None) -> dict:
    if job_id is not None:
        _job(job_id)
    with _db_errors():
        return {"events": _store().audit(job_id)}


@router.get("/jobs/{job_id}/report")
def report(job_id: str, _principal: Read, fmt: Format = "json") -> Response:
    job = _job(job_id)
    if job.get("status") != "succeeded" or not isinstance(job.get("result"), dict):
        raise safe_client_error("report_unavailable", "This job has not published a report.", status_code=409)
    # Keep detail and downloads consistent even when this router is mounted
    # without the console's JSON response middleware.
    job = redact_absolute_paths(job)
    body = json.dumps(job, indent=2, ensure_ascii=False)
    if fmt == "html":
        media = "text/html"
        body = ('<!doctype html><html lang="en"><meta charset="utf-8">'
                "<title>Passive assessment</title><h1>Passive and static assessment</h1>"
                f"<pre>{escape(body)}</pre></html>")
    elif fmt == "md":
        media = "text/markdown"
        # Split only JSON's formatting newlines, not Unicode separators in string values.
        body = "# Passive and static assessment\n\n" + "\n".join(f"    {ln}" for ln in body.split("\n")) + "\n"
    else:
        media = "application/json"
    return Response(content=body, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="passive-{job_id}.{fmt}"'})
