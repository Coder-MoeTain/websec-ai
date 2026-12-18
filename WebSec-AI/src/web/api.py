"""JSON API for the research console."""

from __future__ import annotations

import json
import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Cookie, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from src.config import load_config
from src.device import detect_device
from src.paths import REPORTS_DIR
from src.training import progress as train_progress
from src.model.labels import LABEL_NAMES
from src.training.lineage import resolve_detection_threshold
from src.web.auth import (
    OPEN_PRINCIPAL,
    SESSION_COOKIE,
    RequireDetect,
    RequireEvaluate,
    RequireExport,
    RequireRead,
    RequireTrain,
    auth_configured,
    cookie_settings,
    create_session,
    open_access_allowed,
    principal_from_request,
    revoke_session,
)
from src.web import jobs
from research.agent.foundation.api import router as foundation_router
from src.web.agent_api import router as agent_router
from src.web.dashboard import router as dashboard_router
from src.web.rag_api import router as rag_router
from src.web.research_datasets import router as research_datasets_router
from src.web.services import dataset_summary, detect_checkpoint_choice, latest_evaluation, model_detail, status_payload

API_PREFIX = "/api"
router = APIRouter(prefix=API_PREFIX)
router.include_router(dashboard_router)
router.include_router(research_datasets_router)
router.include_router(rag_router)
router.include_router(agent_router)
router.include_router(foundation_router)

# Research-only Threat Intelligence Incremental RAG (Task 6.36).
# Not connected to default agent tools; live ingest gated; does not write cyber_kb_v1.
from research.threat_intel_incremental_v1.api import router as threat_intel_router

router.include_router(threat_intel_router)

# Research-only Unified Observation Layer (Task 7.2).
# Dual-write capture via adapters / research APIs only — not wired into default Agent or Model Chat.
from research.observation_layer_v1.api import router as observation_layer_router

router.include_router(observation_layer_router)

# Phase 8 Command Center UI — read-only pilot/task-8.6 projections; does not start scanners.
from research.phase8_command_center_v1.api import router as command_center_router
from research.phase8_command_center_v1.live_api import router as command_center_live_router
from research.autonomous_execution_v1.api import router as command_center_autonomous_router
from research.autonomous_assessment_v1.api import router as command_center_assessment_router

router.include_router(command_center_router)
router.include_router(command_center_live_router)
router.include_router(command_center_autonomous_router)
router.include_router(command_center_assessment_router)


def _request_id(request: Request) -> str:
    return str(getattr(request.state, "request_id", None) or uuid.uuid4().hex)


class TrainStartBody(BaseModel):
    confirm: bool = False
    freeze_encoder: bool = False
    max_steps: int | None = Field(default=None, ge=1)
    epochs: int | None = Field(default=None, strict=True, ge=1)
    device: str = "auto"
    pipeline: str = Field(default="codebert", pattern="^(codebert|qwen_sft)$")
    config: str | None = Field(
        default=None,
        max_length=260,
        description="Qwen SFT experiment YAML under research/configs/experiments/",
    )


class EvalStartBody(BaseModel):
    device: str = "auto"


class DetectBody(BaseModel):
    source_code: str = Field(..., max_length=500_000)
    language: str = "python"
    device: str = "auto"


class SessionBody(BaseModel):
    token: str = Field(..., min_length=8, max_length=4096)


@router.get("/auth/status")
def api_auth_status(
    authorization: Annotated[str | None, Header()] = None,
    websec_session: Annotated[str | None, Cookie()] = None,
) -> dict[str, Any]:
    principal = principal_from_request(authorization, websec_session)
    open_mode = open_access_allowed()
    if principal is None and open_mode:
        principal = OPEN_PRINCIPAL
    return {
        "auth_configured": auth_configured(),
        "open_access": open_mode,
        "roles_supported": ["viewer", "analyst", "researcher", "admin"],
        "session_cookie": SESSION_COOKIE,
        "authenticated": principal is not None,
        "role": principal.role if principal else None,
    }


@router.post("/auth/session")
def api_auth_session(body: SessionBody, response: Response) -> dict[str, Any]:
    if not auth_configured():
        raise HTTPException(
            status_code=503,
            detail={"error": "auth_not_configured", "message": "Configure WEBSEC_API_TOKEN(S) first."},
        )
    issued = create_session(body.token)
    if issued is None:
        raise HTTPException(status_code=401, detail={"error": "unauthorized", "message": "Invalid token."})
    session_id, principal = issued
    settings = cookie_settings()
    response.set_cookie(key=SESSION_COOKIE, value=session_id, **settings)
    return {"ok": True, "role": principal.role, "via": "cookie", "expires_in": settings["max_age"]}


@router.post("/auth/logout")
def api_auth_logout(request: Request, response: Response, _principal: RequireRead) -> dict[str, Any]:
    revoke_session(request.cookies.get(SESSION_COOKIE))
    settings = cookie_settings()
    response.delete_cookie(
        SESSION_COOKIE,
        path="/",
        secure=bool(settings["secure"]),
        httponly=True,
        samesite=settings["samesite"],
    )
    return {"ok": True}


@router.get("/status")
def api_status(_principal: RequireRead) -> dict[str, Any]:
    return status_payload()


@router.get("/dataset/summary")
def api_dataset_summary(_principal: RequireRead) -> dict[str, Any]:
    return dataset_summary()


@router.post("/train/start")
def api_train_start(body: TrainStartBody, principal: RequireTrain) -> dict[str, Any]:
    readiness = status_payload()["readiness"]
    blockers = list((readiness.get("decision") or {}).get("blockers") or [])
    result = jobs.start_train(
        confirm=body.confirm,
        freeze_encoder=body.freeze_encoder,
        max_steps=body.max_steps,
        epochs=body.epochs,
        device=body.device,
        pipeline=body.pipeline,
        config=body.config,
        readiness_blockers=blockers,
        owner_role=principal.role,
        owner_fingerprint=principal.token_fingerprint,
    )
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result)
    return result


@router.post("/train/stop")
def api_train_stop(_principal: RequireTrain) -> dict[str, Any]:
    result = jobs.stop_train()
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result)
    return result


@router.get("/train/status")
def api_train_status(_principal: RequireRead) -> dict[str, Any]:
    return jobs.train_status()


@router.get("/train/progress")
def api_train_progress(_principal: RequireRead, resources: bool = Query(default=True)) -> dict[str, Any]:
    return jobs.train_progress_payload(include_resources=resources)


@router.get("/train/gpus")
def api_train_gpus(_principal: RequireRead) -> dict[str, Any]:
    """Live GPU usage statistics for the Train page (nvidia-smi + torch)."""
    from src.web.resources import sample_resources

    sample = sample_resources("auto")
    return {
        "cuda_available": bool((sample.get("gpu") or {}).get("available")),
        "gpus": sample.get("gpus") or [],
        "summary": sample.get("gpu_summary"),
        "sampled_at": sample.get("sampled_at"),
        "cpu_percent": sample.get("cpu_percent"),
        "ram": sample.get("ram"),
    }


@router.get("/train/history")
def api_train_history(_principal: RequireRead, limit: int = Query(default=5000, ge=1, le=50000)) -> dict[str, Any]:
    return jobs.train_history_payload(limit=limit)


@router.get("/train/events")
def api_train_events(
    _principal: RequireRead,
    offset: int = 0,
    limit: int = Query(default=200, ge=1, le=2000),
) -> dict[str, Any]:
    return jobs.train_events_payload(offset=max(0, offset), limit=limit)


@router.get("/train/logs")
def api_train_logs(_principal: RequireRead, offset: int = 0, limit: int = 400) -> dict[str, Any]:
    return jobs.train_logs(offset=max(0, offset), limit=min(max(limit, 1), 2000))


@router.get("/train/checkpoints")
def api_train_checkpoints(_principal: RequireRead) -> dict[str, Any]:
    return jobs.checkpoint_metadata()


@router.get("/model")
def api_model(_principal: RequireRead) -> dict[str, Any]:
    return model_detail()


@router.get("/experiments")
def api_experiments(_principal: RequireRead, limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
    return {"experiments": train_progress.list_experiments(limit=limit)}


@router.get("/experiments/export")
def api_experiments_export(_principal: RequireExport, fmt: str = Query(default="json")) -> Any:
    rows = train_progress.list_experiments(limit=100)
    listing = {"experiments": rows}
    if fmt.lower() == "csv":
        import csv
        import io

        buffer = io.StringIO()
        fieldnames = ["job_id", "status", "mode", "device", "best_validation_macro_f1", "archived_at"]
        writer = csv.DictWriter(buffer, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
        return PlainTextResponse(buffer.getvalue(), media_type="text/csv")
    return JSONResponse(listing)


@router.get("/experiments/{job_id}")
def api_experiment_detail(job_id: str, _principal: RequireRead) -> dict[str, Any]:
    payload = train_progress.load_experiment(job_id)
    if payload is None:
        raise HTTPException(status_code=404, detail={"error": "not_found", "message": "Unknown experiment."})
    return payload


@router.post("/evaluate/run")
def api_evaluate_run(body: EvalStartBody, _principal: RequireEvaluate) -> dict[str, Any]:
    result = jobs.start_eval(device=body.device)
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result)
    return result


@router.post("/evaluate/stop")
def api_evaluate_stop(_principal: RequireEvaluate) -> dict[str, Any]:
    return jobs.stop_eval()


@router.get("/evaluate/status")
def api_evaluate_status(_principal: RequireRead) -> dict[str, Any]:
    return jobs.eval_status()


@router.get("/evaluate/logs")
def api_evaluate_logs(_principal: RequireRead, offset: int = 0, limit: int = 200) -> dict[str, Any]:
    return jobs.eval_logs(offset=max(0, offset), limit=min(max(limit, 1), 2000))


@router.get("/evaluate/latest")
def api_evaluate_latest(_principal: RequireRead) -> dict[str, Any]:
    return latest_evaluation()


@router.get("/evaluate/history")
def api_evaluate_history(_principal: RequireRead, limit: int = Query(default=20, ge=1, le=100)) -> dict[str, Any]:
    return jobs.evaluation_history(limit=limit)


@router.get("/evaluate/threshold")
def api_evaluate_threshold(_principal: RequireRead) -> dict[str, Any]:
    path = REPORTS_DIR / "evaluation" / "threshold_calibration.json"
    binding = resolve_detection_threshold(checkpoint_sha256=None)
    payload: dict[str, Any] = {
        "present": path.is_file(),
        "path": "reports/evaluation/threshold_calibration.json",
        "binding": {key: binding.get(key) for key in ("accepted", "threshold", "errors", "checkpoint_sha256", "validation_sha256", "config_sha256", "dataset_manifest_sha256", "label_mapping")},
    }
    if not path.is_file():
        payload["message"] = "No validation threshold calibration report yet."
        return payload
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        payload["message"] = "threshold_calibration.json is corrupt."
        return payload
    if isinstance(raw, dict):
        raw.pop("checkpoint", None)
        payload["calibration"] = raw
    return payload


@router.get("/detect/checkpoint")
def api_detect_checkpoint(_principal: RequireDetect) -> dict[str, Any]:
    return detect_checkpoint_choice()


@router.post("/detect")
def api_detect(body: DetectBody, request: Request, _principal: RequireDetect) -> dict[str, Any]:
    request_id = _request_id(request)
    source = (body.source_code or "").strip()
    if not source:
        raise HTTPException(status_code=400, detail={"error": "empty_source", "message": "source_code is required."})
    choice = detect_checkpoint_choice()
    if choice["mode"] == "unavailable" or not choice.get("checkpoint"):
        raise HTTPException(
            status_code=409,
            detail={"error": "no_checkpoint", "message": "No usable fine-tuned checkpoint is available."},
        )

    from src.training.checkpoint_verify import verify_checkpoint

    verification = verify_checkpoint(choice["checkpoint"])
    if not verification.get("ok"):
        raise HTTPException(
            status_code=409,
            detail={"error": "checkpoint_invalid", "message": "Checkpoint failed verification.", "request_id": request_id},
        )

    try:
        device_info = detect_device(body.device or "auto")
        device_name = device_info["device"]
    except Exception:  # noqa: BLE001
        raise HTTPException(status_code=500, detail={"error": "device", "message": "Unable to select a compute device.", "request_id": request_id})

    config = load_config()
    max_length = int(verification.get("max_sequence_length") or (config.get("training") or {}).get("max_sequence_length") or 256)
    checkpoint_sha = verification.get("sha256") or (verification.get("identity") or {}).get("sha256")
    if not checkpoint_sha:
        raise HTTPException(
            status_code=409,
            detail={"error": "checkpoint_invalid", "message": "Checkpoint has no verified identity.", "request_id": request_id},
        )
    binding = resolve_detection_threshold(checkpoint_sha256=str(checkpoint_sha), config=config,
                                          checkpoint=choice["checkpoint"])
    if not binding.get("accepted"):
        raise HTTPException(
            status_code=409,
            detail={
                "error": "threshold_rejected",
                "message": "The validation threshold does not match this checkpoint, dataset, and configuration.",
                "reasons": binding.get("errors") or [],
                "request_id": request_id,
            },
        )
    threshold = float(binding["threshold"])
    from src.model.inference import load_for_inference, predict_label

    try:
        model, tokenizer, pooling = load_for_inference(
            choice["base_dir"],
            device_name,
            checkpoint=choice["checkpoint"],
            expected_sha256=str(checkpoint_sha),
        )
        prediction = predict_label(
            model,
            tokenizer,
            source,
            device_name,
            max_length=max_length,
            threshold=threshold,
        )
    except Exception:  # noqa: BLE001
        raise HTTPException(
            status_code=500,
            detail={"error": "inference_failed", "message": "Inference failed.", "request_id": request_id},
        )

    label = int(prediction["label"])
    probs = prediction.get("probabilities") or [0.0, 0.0]
    truncated = bool(prediction.get("truncated"))
    limitations = [
        "Binary vulnerable/secure classifier only.",
        "Does not assign CWE IDs.",
        "Does not execute code.",
        f"Sequences longer than {max_length} tokens are truncated before classification.",
        "AI-assisted assessment. Results require verification and are not a substitute for a complete security audit.",
    ]
    if truncated:
        limitations.insert(0, "This input was truncated to the configured sequence length.")
    return {
        "ok": True,
        "request_id": request_id,
        "language": body.language,
        "label": label,
        "label_name": LABEL_NAMES.get(label, "unknown"),
        "probabilities": {"secure": float(probs[0]), "vulnerable": float(probs[1]) if len(probs) > 1 else 0.0},
        "classification_threshold": float(threshold),
        "threshold_binding": {
            "accepted": True,
            "checkpoint_sha256": binding.get("checkpoint_sha256"),
            "validation_sha256": binding.get("validation_sha256"),
            "config_sha256": binding.get("config_sha256"),
            "dataset_manifest_sha256": binding.get("dataset_manifest_sha256"),
            "label_mapping": binding.get("label_mapping"),
        },
        "decision": prediction.get("decision") or "threshold",
        "latency_ms": prediction.get("latency_ms"),
        "truncated": truncated,
        "region_truncated": prediction.get("region_truncated"),
        "model_version": f"codebert-binary-{checkpoint_sha}",
        "checkpoint_sha256": checkpoint_sha,
        "supported_analysis_scope": "binary_source_classification",
        "limitations": limitations,
        "checkpoint": {
            "mode": choice.get("mode"),
            "message": choice.get("message"),
            "sha256": verification.get("sha256") or (verification.get("identity") or {}).get("sha256"),
        },
        "pooling": pooling,
        "device": {"device": device_info.get("device"), "backend": device_info.get("backend")},
        "note": "AI-assisted assessment. Results require verification and are not a substitute for a complete security audit.",
    }


@router.get("/pilot/status")
def api_pilot_status(_principal: RequireRead) -> dict[str, Any]:
    from src.pilot.status import pilot_status

    return pilot_status()


@router.get("/pilot/zap")
def api_zap_evidence(
    _principal: RequireRead, download: bool = False, fmt: Literal["json", "html", "md"] = "json",
) -> Response:
    from src.pilot.zap.evidence import read_report
    from src.pilot.zap.report import render_html, render_markdown

    report = read_report()
    if report is None:
        if download or fmt != "json":
            raise HTTPException(404, detail={"message": "No ZAP evidence snapshot is saved."})
        report = {"status": "not_imported"}
    headers = {"Cache-Control": "no-store"}
    if download or fmt != "json":
        headers["Content-Disposition"] = f'attachment; filename="zap-assessment.{fmt}"'
    if fmt == "html":
        return Response(render_html(report), media_type="text/html", headers=headers)
    if fmt == "md":
        return Response(render_markdown(report), media_type="text/markdown", headers=headers)
    return JSONResponse(report, headers=headers)
