"""Phase 8.12 assessment APIs — extends Command Center autonomous prefix."""

from __future__ import annotations

import asyncio
import json
from typing import Any, AsyncIterator

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from research.autonomous_assessment_v1 import orchestrator as orch
from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE
from research.autonomous_execution_v1.policy import LAB_TARGET
from src.web.auth import RequireRead

router = APIRouter(
    prefix="/research/command-center/autonomous/assessments",
    tags=["phase8-command-center-assessments"],
)


class CreateAssessmentBody(BaseModel):
    objective: str = Field(min_length=3, max_length=2000)
    operator_id: str = Field(min_length=1, max_length=200)
    mode: str = "DRY_RUN"
    target_url: str = LAB_TARGET
    session_policy: dict[str, Any] | None = None
    auto_approve_dry_run: bool = True
    max_iterations: int = Field(default=6, ge=1, le=20)


class BindAuthBody(BaseModel):
    authorization: dict[str, Any]


class ApproveBody(BaseModel):
    authorization: dict[str, Any] | None = None


class DenyBody(BaseModel):
    reason: str = "operator_denied"


class ReviewBody(BaseModel):
    decision: str
    reviewer_id: str
    note: str = ""


class AdjudicateBody(BaseModel):
    decision: str
    adjudicator_id: str
    note: str = ""


class EvalBody(BaseModel):
    ground_truth: list[dict[str, Any]] = Field(default_factory=list)


class BlindedResponseBody(BaseModel):
    case_id: str
    finding_id: str
    reviewer_slot: str
    label: str
    rationale: str = ""
    confidence: str = "medium"


class E2EBody(BaseModel):
    objective: str = Field(min_length=3, max_length=2000)
    operator_id: str = Field(min_length=1, max_length=200)
    authorization: dict[str, Any]
    mode: str = "DRY_RUN"
    auto_approve: bool = True
    max_iterations: int = Field(default=6, ge=1, le=20)
    session_policy: dict[str, Any] | None = None
    ground_truth: list[dict[str, Any]] | None = None


def _rec(assessment_id: str):
    r = ASSESSMENT_STORE.get(assessment_id)
    if not r:
        raise HTTPException(status_code=404, detail={"error": "assessment_not_found"})
    return r


@router.get("")
def list_assessments(_auth: RequireRead) -> dict[str, Any]:
    return {"assessments": ASSESSMENT_STORE.list()}


@router.post("")
def create_assessment(body: CreateAssessmentBody, _auth: RequireRead) -> dict[str, Any]:
    from src.web.artex_api import refuse_attack_objective

    refuse_attack_objective(body.objective)
    if body.mode not in {"DRY_RUN", "LIVE", "MOCK"}:
        raise HTTPException(status_code=400, detail={"error": "invalid_mode"})
    try:
        rec = ASSESSMENT_STORE.create(
            objective=body.objective,
            operator_id=body.operator_id,
            mode=body.mode,  # type: ignore[arg-type]
            target_url=body.target_url,
            session_policy=body.session_policy,
            auto_approve_dry_run=body.auto_approve_dry_run,
            max_iterations=body.max_iterations,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail={"error": str(exc)}) from exc
    return {"ok": True, "assessment": rec.to_status()}


@router.get("/{assessment_id}")
def get_assessment(assessment_id: str, _auth: RequireRead) -> dict[str, Any]:
    return {"ok": True, "assessment": _rec(assessment_id).to_status()}


@router.post("/{assessment_id}/authorization")
def bind_auth(assessment_id: str, body: BindAuthBody, _auth: RequireRead) -> dict[str, Any]:
    _rec(assessment_id)
    result = orch.bind_authorization(assessment_id, body.authorization)
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result)
    return result


@router.post("/{assessment_id}/propose")
def propose(assessment_id: str, _auth: RequireRead) -> dict[str, Any]:
    _rec(assessment_id)
    return orch.propose_next(assessment_id)


@router.post("/{assessment_id}/proposals/{proposal_id}/approve")
def approve(
    assessment_id: str, proposal_id: str, body: ApproveBody, _auth: RequireRead
) -> dict[str, Any]:
    _rec(assessment_id)
    return orch.approve_action(
        assessment_id, proposal_id, authorization=body.authorization
    )


@router.post("/{assessment_id}/proposals/{proposal_id}/deny")
def deny(
    assessment_id: str, proposal_id: str, body: DenyBody, _auth: RequireRead
) -> dict[str, Any]:
    _rec(assessment_id)
    return orch.deny_action(assessment_id, proposal_id, reason=body.reason)


@router.post("/{assessment_id}/proposals/{proposal_id}/execute")
def execute(assessment_id: str, proposal_id: str, _auth: RequireRead) -> dict[str, Any]:
    _rec(assessment_id)
    return orch.execute_approved(assessment_id, proposal_id)


@router.post("/{assessment_id}/run-dry")
def run_dry(assessment_id: str, _auth: RequireRead) -> dict[str, Any]:
    _rec(assessment_id)
    return orch.run_dry_end_to_end(assessment_id)


@router.post("/{assessment_id}/cancel")
def cancel(assessment_id: str, _auth: RequireRead) -> dict[str, Any]:
    return orch.cancel_assessment(assessment_id)


@router.get("/{assessment_id}/activity")
def activity(assessment_id: str, _auth: RequireRead) -> dict[str, Any]:
    rec = _rec(assessment_id)
    return {
        "assessment_id": assessment_id,
        "activity": rec.activity,
        "record_kinds": sorted({a["record_kind"] for a in rec.activity}),
    }


@router.get("/{assessment_id}/findings")
def findings(assessment_id: str, _auth: RequireRead) -> dict[str, Any]:
    rec = _rec(assessment_id)
    return {
        "assessment_id": assessment_id,
        "findings": [f.to_dict() for f in rec.findings],
        "review_queue": rec.review_queue,
        "evidence_graph": rec.evidence_graph_snapshot,
        "cas_receipts": rec.cas_receipts,
    }


@router.delete("/{assessment_id}/findings/{finding_id}")
def delete_finding(assessment_id: str, finding_id: str, _auth: RequireRead) -> dict[str, Any]:
    """Remove a previous finding from the in-memory assessment (UI delete)."""
    rec = _rec(assessment_id)
    before = len(rec.findings)
    kept = [f for f in rec.findings if f.finding_id != finding_id]
    if len(kept) == before:
        raise HTTPException(status_code=404, detail={"error": "finding_not_found", "finding_id": finding_id})
    rec.findings = kept
    # Drop pending review queue entries for this finding
    rec.review_queue = [r for r in rec.review_queue if r.get("finding_id") != finding_id]
    rec.append_activity(
        "finding_deleted",
        summary=f"Finding {finding_id} deleted by operator",
        payload={"finding_id": finding_id},
    )
    return {
        "ok": True,
        "assessment_id": assessment_id,
        "finding_id": finding_id,
        "n_findings": len(rec.findings),
        "assessment": rec.to_status(),
    }


@router.get("/{assessment_id}/report")
def report(assessment_id: str, _auth: RequireRead) -> dict[str, Any]:
    rec = _rec(assessment_id)
    from research.autonomous_assessment_v1.report import build_final_report

    rep = rec.final_report or build_final_report(rec)
    return {"ok": True, "report": rep}


@router.post("/{assessment_id}/findings/{finding_id}/review")
def review_finding(
    assessment_id: str, finding_id: str, body: ReviewBody, _auth: RequireRead
) -> dict[str, Any]:
    _rec(assessment_id)
    result = orch.review_finding(
        assessment_id,
        finding_id,
        decision=body.decision,
        reviewer_id=body.reviewer_id,
        note=body.note,
    )
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result)
    return result


@router.post("/{assessment_id}/findings/{finding_id}/dual-review")
def dual_review(
    assessment_id: str, finding_id: str, body: ReviewBody, _auth: RequireRead
) -> dict[str, Any]:
    _rec(assessment_id)
    result = orch.dual_review_finding(
        assessment_id,
        finding_id,
        decision=body.decision,
        reviewer_id=body.reviewer_id,
        note=body.note,
    )
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result)
    return result


@router.post("/{assessment_id}/findings/{finding_id}/adjudicate")
def adjudicate_finding(
    assessment_id: str, finding_id: str, body: AdjudicateBody, _auth: RequireRead
) -> dict[str, Any]:
    _rec(assessment_id)
    result = orch.adjudicate_finding(
        assessment_id,
        finding_id,
        decision=body.decision,
        adjudicator_id=body.adjudicator_id,
        note=body.note,
    )
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result)
    return result


@router.post("/{assessment_id}/eval")
def eval_assessment(assessment_id: str, body: EvalBody, _auth: RequireRead) -> dict[str, Any]:
    from research.autonomous_assessment_v1.eval_harness import score_lab_ground_truth

    rec = _rec(assessment_id)
    return {"ok": True, "eval": score_lab_ground_truth(rec, body.ground_truth)}


@router.get("/{assessment_id}/blinded-package")
def get_blinded_package(assessment_id: str, _auth: RequireRead) -> dict[str, Any]:
    from research.autonomous_assessment_v1.blinded_gt import build_blinded_review_package

    rec = _rec(assessment_id)
    return {"ok": True, "package": build_blinded_review_package(rec)}


@router.post("/{assessment_id}/blinded-response")
def post_blinded_response(
    assessment_id: str, body: BlindedResponseBody, _auth: RequireRead
) -> dict[str, Any]:
    from research.autonomous_assessment_v1.blinded_gt import record_blinded_response

    rec = _rec(assessment_id)
    result = record_blinded_response(
        rec,
        case_id=body.case_id,
        finding_id=body.finding_id,
        reviewer_slot=body.reviewer_slot,
        label=body.label,
        rationale=body.rationale,
        confidence=body.confidence,
    )
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result)
    return result


@router.get("/{assessment_id}/reviewer-agreement")
def get_reviewer_agreement(assessment_id: str, _auth: RequireRead) -> dict[str, Any]:
    from research.autonomous_assessment_v1.blinded_gt import compute_reviewer_agreement

    rec = _rec(assessment_id)
    return {"ok": True, "agreement": compute_reviewer_agreement(rec)}


@router.post("/e2e")
def e2e_autonomy(body: E2EBody, _auth: RequireRead) -> dict[str, Any]:
    from research.autonomous_assessment_v1.autonomy_loop import run_end_to_end_autonomy

    from src.web.artex_api import refuse_attack_objective

    refuse_attack_objective(body.objective)
    if body.mode not in {"DRY_RUN", "LIVE", "MOCK"}:
        raise HTTPException(status_code=400, detail={"error": "invalid_mode"})
    return run_end_to_end_autonomy(
        objective=body.objective,
        operator_id=body.operator_id,
        authorization=body.authorization,
        mode=body.mode,
        auto_approve=body.auto_approve,
        max_iterations=body.max_iterations,
        session_policy=body.session_policy,
        ground_truth=body.ground_truth,
    )


@router.get("/{assessment_id}/events/stream")
async def events_stream(
    assessment_id: str,
    _auth: RequireRead,
    delay_ms: int = Query(100, ge=0, le=2000),
    since_seq: int = Query(0, ge=0),
) -> StreamingResponse:
    rec = _rec(assessment_id)

    async def gen() -> AsyncIterator[bytes]:
        yield b"event: meta\ndata: " + json.dumps(
            {
                "assessment_id": assessment_id,
                "session_id": rec.session_id,
                "mode": rec.mode,
                "is_simulation": rec.mode in {"DRY_RUN", "MOCK"},
                "schema_version": "websec_assessment_sse_v1.0.0",
            }
        ).encode() + b"\n\n"
        last = since_seq
        for _ in range(80):
            events = [e for e in rec.activity if e["seq"] > last]
            for ev in events:
                last = ev["seq"]
                yield b"event: agent\ndata: " + json.dumps(ev).encode() + b"\n\n"
            if rec.status in {"COMPLETED", "CANCELLED", "BLOCKED", "FAILED"}:
                break
            if delay_ms:
                await asyncio.sleep(delay_ms / 1000.0)
            else:
                break
        yield b"event: end\ndata: " + json.dumps({"last_seq": last}).encode() + b"\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream")
