"""Opt-in, authenticated V2.2 source-only research interface."""

from pathlib import Path
from pickle import UnpicklingError
from threading import Lock
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict, Field

from src.paths import MODELS_DIR, REPORTS_DIR
from src.web.auth import RequireEvaluate

router = APIRouter(tags=["CodeBERT V2.2 research"])
RESEARCH_ROOT = REPORTS_DIR / "codebert_v22"
_slot = Lock()


class ResearchSource(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_code: str = Field(min_length=1, max_length=131072)
    language: str = Field(default="python", min_length=1, max_length=32, pattern=r"^[a-zA-Z0-9_+#.-]+$")
    source_file: str | None = Field(default=None, max_length=256)
    device: Literal["cpu", "cuda"] = "cpu"


def _authenticated(principal):
    if principal.via == "open":
        raise HTTPException(401, detail={"error": "research_auth_required", "message": "Sign in as researcher or admin."})


@router.get("/research/codebert-v22", response_class=HTMLResponse)
def page(principal: RequireEvaluate) -> HTMLResponse:
    _authenticated(principal)
    content = Path(__file__).with_name("templates") / "codebert-v22.html"
    return HTMLResponse(content.read_text(encoding="utf-8"), headers={"Cache-Control": "no-store"})


@router.post("/api/research/codebert-v22/predict")
def predict(body: ResearchSource, request: Request, principal: RequireEvaluate):
    _authenticated(principal)
    if request.headers.get("sec-fetch-site", "").lower() == "cross-site":
        raise HTTPException(403, detail={"error": "cross_site_research_request"})
    if not body.source_code.strip():
        raise HTTPException(422, detail={"error": "empty_source"})
    if len(body.source_code.encode("utf-8")) > 131072:
        raise HTTPException(413, detail={"error": "research_source_too_large"})
    if not _slot.acquire(blocking=False):
        raise HTTPException(429, detail={"error": "research_inference_busy"})
    try:
        from src.evaluation.codebert_v22_inference import predict_source

        return predict_source(RESEARCH_ROOT, MODELS_DIR / "base/codebert-base",
                              body.source_code, body.language.lower(), source_file=body.source_file, device=body.device)
    except (OSError, ValueError, KeyError, RuntimeError, UnpicklingError) as exc:
        raise HTTPException(409, detail={"error": "research_inference_unavailable",
                                        "message": "The pinned research package, device or input could not be verified."}) from exc
    finally:
        _slot.release()
