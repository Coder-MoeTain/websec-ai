"""Assessment store wrapping Phase 8.11 AutonomousSession."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from research.autonomous_execution_v1.events import utc_now
from research.autonomous_execution_v1.policy import LAB_TARGET
from research.autonomous_execution_v1.session import STORE as AUTO_STORE
from research.autonomous_execution_v1.session import AutonomousSession

Mode = Literal["DRY_RUN", "LIVE", "MOCK"]
AssessmentStatus = Literal[
    "CREATED",
    "SCOPE_VALIDATED",
    "AUTHORIZED",
    "PROPOSING",
    "WAITING_APPROVAL",
    "RUNNING",
    "PAUSED",
    "BLOCKED",
    "COMPLETED",
    "CANCELLED",
    "FAILED",
]


@dataclass
class ActionProposal:
    proposal_id: str
    assessment_id: str
    session_id: str
    tool_id: str
    arguments: dict[str, Any]
    fingerprint: str
    rationale: str
    planner: str
    attribution: str  # MODEL_PROPOSAL | DETERMINISTIC_FALLBACK
    created_at: str
    status: str = "PENDING"  # PENDING | APPROVED | DENIED | EXECUTED | EXPIRED | SUPERSEDED
    authorization_id: str | None = None
    approved_at: str | None = None
    denied_at: str | None = None
    deny_reason: str | None = None
    execution_id: str | None = None
    raw_model_output: str | None = None
    parsed_proposal: dict[str, Any] | None = None
    schema_validation: dict[str, Any] | None = None
    policy_validation: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "assessment_id": self.assessment_id,
            "session_id": self.session_id,
            "tool_id": self.tool_id,
            "arguments": self.arguments,
            "fingerprint": self.fingerprint,
            "rationale": self.rationale,
            "planner": self.planner,
            "attribution": self.attribution,
            "created_at": self.created_at,
            "status": self.status,
            "authorization_id": self.authorization_id,
            "approved_at": self.approved_at,
            "denied_at": self.denied_at,
            "deny_reason": self.deny_reason,
            "execution_id": self.execution_id,
            "raw_model_output": self.raw_model_output,
            "parsed_proposal": self.parsed_proposal,
            "schema_validation": self.schema_validation,
            "policy_validation": self.policy_validation,
        }


@dataclass
class AssessmentFinding:
    finding_id: str
    assessment_id: str
    title: str
    tool_id: str
    verification_state: str
    observation_ids: list[str]
    artifact_sha256s: list[str]
    execution_ids: list[str]
    is_simulation: bool
    independent_sources: int
    duplicate_of: str | None = None
    evidence_notes: list[str] = field(default_factory=list)
    confirmed: bool = False
    human_review_id: str | None = None
    # Phase 8.17: system claim before human review (never overwritten by review)
    system_prediction: str = "POSITIVE"  # POSITIVE | NEGATIVE

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "assessment_id": self.assessment_id,
            "title": self.title,
            "tool_id": self.tool_id,
            "verification_state": self.verification_state,
            "observation_ids": list(self.observation_ids),
            "artifact_sha256s": list(self.artifact_sha256s),
            "execution_ids": list(self.execution_ids),
            "is_simulation": self.is_simulation,
            "independent_sources": self.independent_sources,
            "duplicate_of": self.duplicate_of,
            "evidence_notes": list(self.evidence_notes),
            "confirmed": self.confirmed,
            "human_review_id": self.human_review_id,
            "system_prediction": self.system_prediction,
        }


@dataclass
class AssessmentRecord:
    assessment_id: str
    session_id: str
    created_at: str
    objective: str
    target_url: str
    mode: Mode
    status: AssessmentStatus
    operator_id: str
    ooda_stage: str = "IDLE"
    proposals: list[ActionProposal] = field(default_factory=list)
    findings: list[AssessmentFinding] = field(default_factory=list)
    review_queue: list[dict[str, Any]] = field(default_factory=list)
    activity: list[dict[str, Any]] = field(default_factory=list)
    cas_receipts: list[dict[str, Any]] = field(default_factory=list)
    evidence_graph_snapshot: dict[str, Any] = field(default_factory=dict)
    evidence_packs: list[dict[str, Any]] = field(default_factory=list)
    dual_reviews: list[dict[str, Any]] = field(default_factory=list)
    eval_results: dict[str, Any] | None = None
    final_report: dict[str, Any] | None = None
    milestones_enabled: dict[str, bool] = field(
        default_factory=lambda: {
            "A_live": False,
            "B_gpu_planning": False,
            "C_evidence": True,
            "D_human_validation": True,
            "E_e2e_autonomy": True,
            "F_scientific_eval": False,
        }
    )
    stop_reason: str | None = None
    obs_root: str | None = None
    frozen_adapter_sha256: str | None = None
    cancel_requested: bool = False
    auto_approve_dry_run: bool = True
    iterations: int = 0
    max_iterations: int = 6
    scanners_executed: bool = False
    gpu_inference: bool = False
    _lock: threading.RLock = field(default_factory=threading.RLock)

    def auto_session(self) -> AutonomousSession | None:
        return AUTO_STORE.get(self.session_id)

    def append_activity(
        self,
        event_type: str,
        *,
        summary: str,
        record_kind: str = "RECORDED",
        payload: dict[str, Any] | None = None,
        tool_id: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            seq = len(self.activity) + 1
            ev = {
                "schema_version": "websec_assessment_activity_v1.0.0",
                "event_id": f"aact_{self.assessment_id}_{seq:04d}",
                "seq": seq,
                "assessment_id": self.assessment_id,
                "session_id": self.session_id,
                "event_type": event_type,
                "summary": summary,
                "record_kind": record_kind,  # RECORDED | DERIVED_SUMMARY
                "timestamp": utc_now(),
                "ooda_stage": self.ooda_stage,
                "tool_id": tool_id,
                "payload": payload or {},
            }
            self.activity.append(ev)
            # Mirror into 8.11 session events when available
            sess = self.auto_session()
            if sess is not None:
                sess.emit(
                    f"assessment.{event_type}",
                    payload={**ev, "mirrored_from": "autonomous_assessment_v1"},
                )
            return ev

    def pending_proposal(self) -> ActionProposal | None:
        with self._lock:
            for p in reversed(self.proposals):
                if p.status == "PENDING":
                    return p
        return None

    def to_status(self) -> dict[str, Any]:
        with self._lock:
            sess = self.auto_session()
            pending = self.pending_proposal()
            return {
                "schema_version": "websec_assessment_status_v1.0.0",
                "assessment_id": self.assessment_id,
                "session_id": self.session_id,
                "status": self.status,
                "mode": self.mode,
                "ooda_stage": self.ooda_stage,
                "objective": self.objective,
                "target_url": self.target_url,
                "operator_id": self.operator_id,
                "authorization_bound": bool(sess and sess.authorization),
                "authorization_id": (
                    sess.authorization.authorization_id
                    if sess and sess.authorization
                    else None
                ),
                "pending_proposal": pending.to_dict() if pending else None,
                "n_proposals": len(self.proposals),
                "n_findings": len(self.findings),
                "n_review_queue": len(
                    [r for r in self.review_queue if r.get("status") == "PENDING"]
                ),
                "n_activity": len(self.activity),
                "iterations": self.iterations,
                "max_iterations": self.max_iterations,
                "stop_reason": self.stop_reason,
                "scanners_executed": self.scanners_executed,
                "gpu_inference": self.gpu_inference,
                "is_simulation": self.mode in {"DRY_RUN", "MOCK"},
                "live_authorized": False,  # feature≠authorization
                "frozen_adapter_sha256": self.frozen_adapter_sha256,
                "created_at": self.created_at,
                "auto_session_status": sess.to_status() if sess else None,
            }


class AssessmentStore:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._items: dict[str, AssessmentRecord] = {}

    def clear(self) -> None:
        with self._lock:
            self._items.clear()

    def create(
        self,
        *,
        objective: str,
        operator_id: str,
        mode: Mode = "DRY_RUN",
        target_url: str = LAB_TARGET,
        session_policy: dict[str, Any] | None = None,
        obs_root: Path | str | None = None,
        auto_approve_dry_run: bool = True,
        max_iterations: int = 6,
    ) -> AssessmentRecord:
        if target_url.rstrip("/") != LAB_TARGET.rstrip("/"):
            raise ValueError(f"target_must_be_lab_only:{target_url}")
        if mode not in {"DRY_RUN", "LIVE", "MOCK"}:
            raise ValueError("invalid_mode")
        # Underlying 8.11 session uses DRY_RUN|LIVE only
        auto_mode = "LIVE" if mode == "LIVE" else "DRY_RUN"
        sess = AUTO_STORE.create(
            objective=objective,
            operator_id=operator_id,
            mode=auto_mode,  # type: ignore[arg-type]
            target_url=LAB_TARGET,
            session_policy=session_policy,
        )
        aid = f"assess_{uuid4().hex[:12]}"
        rec = AssessmentRecord(
            assessment_id=aid,
            session_id=sess.session_id,
            created_at=utc_now(),
            objective=objective,
            target_url=LAB_TARGET,
            mode=mode,
            status="CREATED",
            operator_id=operator_id,
            obs_root=str(obs_root) if obs_root else None,
            auto_approve_dry_run=auto_approve_dry_run,
            max_iterations=max_iterations,
        )
        rec.append_activity(
            "assessment_initialized",
            summary=f"Assessment created mode={mode}",
            payload={"objective": objective, "target_url": LAB_TARGET, "mode": mode},
        )
        rec.status = "SCOPE_VALIDATED"
        rec.append_activity(
            "scope_validated",
            summary=f"Scope locked to {LAB_TARGET}",
            payload={"target_url": LAB_TARGET, "host": "127.0.0.1", "port": 3000},
        )
        with self._lock:
            self._items[aid] = rec
        return rec

    def get(self, assessment_id: str) -> AssessmentRecord | None:
        with self._lock:
            return self._items.get(assessment_id)

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            return [r.to_status() for r in self._items.values()]


ASSESSMENT_STORE = AssessmentStore()
