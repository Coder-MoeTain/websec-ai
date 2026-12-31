"""FastAPI routes for the Human Validation Center."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Cookie, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel, Field

from research.human_validation_v1 import service
from src.web.auth import (
    OPEN_PRINCIPAL,
    Principal,
    auth_configured,
    open_access_allowed,
    principal_from_request,
)

router = APIRouter(prefix="/human-validation", tags=["human-validation"])


async def require_hv_principal(
    request: Request,
    authorization: Annotated[str | None, Header()] = None,
    websec_session: Annotated[str | None, Cookie()] = None,
) -> Principal:
    principal = principal_from_request(authorization, websec_session)
    if principal is not None:
        request.state.principal = principal
        return principal
    if open_access_allowed():
        request.state.principal = OPEN_PRINCIPAL
        return OPEN_PRINCIPAL
    if not auth_configured():
        raise HTTPException(
            status_code=503,
            detail={"error": "auth_not_configured", "message": "Set WEBSEC_API_TOKEN or WEBSEC_API_TOKENS."},
        )
    raise HTTPException(
        status_code=401,
        detail={"error": "unauthorized", "message": "Valid Bearer token or session cookie required."},
        headers={"WWW-Authenticate": "Bearer"},
    )


HVPrincipal = Annotated[Principal, Depends(require_hv_principal)]


def _raise(exc: service.HVError) -> None:
    raise HTTPException(status_code=exc.status_code, detail={"error": exc.code, "message": exc.message}) from exc


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    slug: str | None = Field(default=None, max_length=80)
    description: str = ""
    dataset_version: str | None = None
    dataset_manifest_hash: str | None = None


class ReviewerCreate(BaseModel):
    user_id: str = Field(min_length=1, max_length=64)
    display_name: str | None = None
    role: str = "reviewer"


class AssignmentCreate(BaseModel):
    project_id: str
    case_id: str | None = None
    reviewer_user_id: str | None = None
    slot: str | None = None
    reason: str | None = None
    reviewer_a: str | None = None
    reviewer_b: str | None = None
    assign_all: bool = False


class ReviewSubmit(BaseModel):
    case_id: str
    decision: str | None = None
    confidence: str | None = None
    rationale: str | None = None
    evidence_references: str | None = None
    case_hash: str | None = None
    submit: bool = True


class AdjudicationSubmit(BaseModel):
    case_id: str
    decision: str
    rationale: str
    evidence_references: str | None = None


class ExportCreate(BaseModel):
    format: Literal["json", "csv"] = "json"


@router.get("/dashboard")
def get_dashboard(principal: HVPrincipal) -> dict[str, Any]:
    try:
        return service.dashboard(principal)
    except service.HVError as exc:
        _raise(exc)
        raise


@router.get("/me")
def get_me(principal: HVPrincipal) -> dict[str, Any]:
    return {
        "user_id": service.actor_id(principal),
        "role": principal.role,
        "manager": service.is_manager(principal),
        "open_access": service.actor_id(principal) == "open",
    }


@router.get("/projects")
def list_projects(principal: HVPrincipal) -> dict[str, Any]:
    try:
        return {"projects": service.list_projects(principal)}
    except service.HVError as exc:
        _raise(exc)
        raise


@router.post("/projects")
def create_project(payload: ProjectCreate, principal: HVPrincipal) -> dict[str, Any]:
    try:
        return service.create_project(principal, payload.model_dump())
    except service.HVError as exc:
        _raise(exc)
        raise


@router.get("/projects/{project_id}")
def get_project(project_id: str, principal: HVPrincipal) -> dict[str, Any]:
    try:
        return service.get_project(principal, project_id)
    except service.HVError as exc:
        _raise(exc)
        raise


@router.get("/projects/{project_id}/statistics")
def get_statistics(project_id: str, principal: HVPrincipal) -> dict[str, Any]:
    try:
        return service.get_statistics(principal, project_id)
    except service.HVError as exc:
        _raise(exc)
        raise


@router.get("/projects/{project_id}/cases")
def list_cases(
    project_id: str,
    principal: HVPrincipal,
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    q: str = "",
    status: str = "",
) -> dict[str, Any]:
    try:
        return service.list_cases(principal, project_id, page=page, page_size=page_size, query=q, status=status)
    except service.HVError as exc:
        _raise(exc)
        raise


@router.get("/cases/{case_id}")
def get_case(case_id: str, principal: HVPrincipal) -> dict[str, Any]:
    try:
        return service.get_case(principal, case_id)
    except service.HVError as exc:
        _raise(exc)
        raise


@router.post("/reviewers")
def register_reviewer(payload: ReviewerCreate, principal: HVPrincipal) -> dict[str, Any]:
    try:
        return service.register_reviewer(principal, payload.model_dump())
    except service.HVError as exc:
        _raise(exc)
        raise


@router.post("/assignments")
def create_assignment(payload: AssignmentCreate, principal: HVPrincipal) -> dict[str, Any]:
    try:
        if payload.assign_all:
            if not payload.reviewer_a or not payload.reviewer_b:
                raise service.HVError("validation_error", "reviewer_a and reviewer_b are required.")
            return service.assign_project_slots(principal, payload.project_id, payload.reviewer_a, payload.reviewer_b)
        if not payload.case_id or not payload.reviewer_user_id or not payload.slot:
            raise service.HVError("validation_error", "case_id, reviewer_user_id, and slot are required.")
        return service.create_assignment(principal, payload.model_dump())
    except service.HVError as exc:
        _raise(exc)
        raise


@router.get("/assignments/me")
def assignments_me(principal: HVPrincipal) -> dict[str, Any]:
    try:
        return {"assignments": service.my_assignments(principal)}
    except service.HVError as exc:
        _raise(exc)
        raise


@router.get("/projects/{project_id}/assignments")
def project_assignments(project_id: str, principal: HVPrincipal) -> dict[str, Any]:
    try:
        return service.project_assignments(principal, project_id)
    except service.HVError as exc:
        _raise(exc)
        raise


@router.post("/reviews")
def submit_review(payload: ReviewSubmit, principal: HVPrincipal) -> dict[str, Any]:
    try:
        return service.submit_review(principal, payload.model_dump())
    except service.HVError as exc:
        _raise(exc)
        raise


@router.get("/reviews/me")
def reviews_me(principal: HVPrincipal) -> dict[str, Any]:
    try:
        return {"reviews": service.my_reviews(principal)}
    except service.HVError as exc:
        _raise(exc)
        raise


@router.get("/reviews/{review_id}")
def get_review(review_id: str, principal: HVPrincipal) -> dict[str, Any]:
    try:
        return service.get_review(principal, review_id)
    except service.HVError as exc:
        _raise(exc)
        raise


@router.get("/projects/{project_id}/agreement")
def project_agreement(project_id: str, principal: HVPrincipal) -> dict[str, Any]:
    try:
        return service.project_agreement(principal, project_id)
    except service.HVError as exc:
        _raise(exc)
        raise


@router.get("/projects/{project_id}/disagreements")
def project_disagreements(project_id: str, principal: HVPrincipal) -> dict[str, Any]:
    try:
        return service.project_disagreements(principal, project_id)
    except service.HVError as exc:
        _raise(exc)
        raise


@router.get("/adjudications")
def list_adjudications(principal: HVPrincipal, project_id: str | None = None) -> dict[str, Any]:
    try:
        return {"items": service.list_adjudications(principal, project_id)}
    except service.HVError as exc:
        _raise(exc)
        raise


@router.post("/adjudications")
def submit_adjudication(payload: AdjudicationSubmit, principal: HVPrincipal) -> dict[str, Any]:
    try:
        return service.submit_adjudication(principal, payload.model_dump())
    except service.HVError as exc:
        _raise(exc)
        raise


@router.post("/projects/{project_id}/export")
def create_export(project_id: str, principal: HVPrincipal, payload: ExportCreate | None = None) -> dict[str, Any]:
    try:
        fmt = payload.format if payload else "json"
        return service.create_export(principal, project_id, fmt)
    except service.HVError as exc:
        _raise(exc)
        raise


@router.get("/exports/{export_id}")
def get_export(export_id: str, principal: HVPrincipal) -> dict[str, Any]:
    try:
        return service.get_export(principal, export_id)
    except service.HVError as exc:
        _raise(exc)
        raise


@router.get("/sealed-gold")
def sealed_gold(principal: HVPrincipal) -> dict[str, Any]:
    try:
        service.audit  # keep import live for type checkers
        service.deny_gold()
    except service.HVError as exc:
        _raise(exc)
        raise
    return {}
