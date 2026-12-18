"""Autonomous assessment session store."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from research.authorization_v1.schema import AgentAuthorization
from research.autonomous_execution_v1.events import new_event, utc_now
from research.autonomous_execution_v1.policy import DEFAULT_BUDGETS, LAB_TARGET

Mode = Literal["DRY_RUN", "LIVE"]
SessionStatus = Literal[
    "CREATED",
    "CONFIGURED",
    "AUTHORIZED",
    "RUNNING",
    "PAUSED",
    "BLOCKED",
    "COMPLETED",
    "CANCELLED",
    "FAILED",
]

BrainState = Literal[
    "IDLE",
    "AI_REASONING",
    "TOOL_PROPOSAL",
    "SCHEMA_VALIDATION",
    "POLICY_VALIDATION",
    "SESSION_AUTHORIZATION_CHECK",
    "TOOL_EXECUTION",
    "OBSERVATION_CAPTURE",
    "EVIDENCE_UPDATE",
    "RESULT_EVALUATION",
    "NEXT_ACTION",
    "COMPLETED",
]


@dataclass
class ExecutionRecord:
    execution_id: str
    tool_id: str
    arguments: dict[str, Any]
    fingerprint: str
    mode: Mode
    status: str
    started_at: str | None = None
    finished_at: str | None = None
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    tool_version: str | None = None
    observation_id: str | None = None
    artifact_sha256: str | None = None
    scanners_executed: bool = False
    is_simulation: bool = True
    authorization_id: str | None = None
    proposal: dict[str, Any] | None = None
    rationale: str | None = None
    error: str | None = None
    # Phase 8.16 / 8.15 GAP remediation — approved vs executed fidelity
    registry_arguments: dict[str, Any] | None = None
    mapping_reason: str | None = None


@dataclass
class AutonomousSession:
    session_id: str
    created_at: str
    objective: str
    target_url: str = LAB_TARGET
    mode: Mode = "DRY_RUN"
    status: SessionStatus = "CREATED"
    brain_state: BrainState = "IDLE"
    operator_id: str | None = None
    authorization: AgentAuthorization | None = None
    session_policy: dict[str, Any] = field(default_factory=dict)
    budgets: dict[str, Any] = field(default_factory=lambda: dict(DEFAULT_BUDGETS))
    events: list[dict[str, Any]] = field(default_factory=list)
    executions: list[ExecutionRecord] = field(default_factory=list)
    fingerprints_used: dict[str, int] = field(default_factory=dict)
    observations: list[dict[str, Any]] = field(default_factory=list)
    evidence_nodes: list[dict[str, Any]] = field(default_factory=list)
    evidence_edges: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    replan_count: int = 0
    invocations_used: int = 0
    cancel_requested: bool = False
    pause_requested: bool = False
    stop_reason: str | None = None
    assessment_report: dict[str, Any] | None = None
    frozen_adapter_sha256: str | None = None
    notes: list[str] = field(default_factory=list)
    _lock: threading.RLock = field(default_factory=threading.RLock)

    def emit(self, event_type: str, **kwargs: Any) -> dict[str, Any]:
        with self._lock:
            seq = len(self.events) + 1
            ev = new_event(
                self.session_id,
                event_type,
                seq=seq,
                brain_state=kwargs.pop("brain_state", self.brain_state),
                tool_id=kwargs.pop("tool_id", None),
                payload=kwargs.pop("payload", None) or kwargs.get("payload") or {},
            )
            if "is_simulation" in kwargs:
                ev["is_simulation"] = kwargs["is_simulation"]
            else:
                ev["is_simulation"] = self.mode == "DRY_RUN"
            # merge remaining into payload
            for k, v in list(kwargs.items()):
                if k not in {"payload", "is_simulation"}:
                    ev["payload"][k] = v
            self.events.append(ev)
            return ev

    def set_brain(self, state: BrainState) -> None:
        with self._lock:
            self.brain_state = state
            self.emit("agent.state_changed", brain_state=state, payload={"brain_state": state})

    def budget_remaining(self) -> dict[str, Any]:
        with self._lock:
            return {
                "invocations_remaining": max(
                    0, int(self.budgets["max_tool_invocations"]) - self.invocations_used
                ),
                "replans_remaining": max(
                    0, int(self.budgets["max_replan_cycles"]) - self.replan_count
                ),
                "invocations_used": self.invocations_used,
                "replan_count": self.replan_count,
            }

    def to_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "schema_version": "websec_autonomous_session_status_v1.0.0",
                "session_id": self.session_id,
                "status": self.status,
                "mode": self.mode,
                "brain_state": self.brain_state,
                "objective": self.objective,
                "target_url": self.target_url,
                "operator_id": self.operator_id,
                "authorization_id": (
                    self.authorization.authorization_id if self.authorization else None
                ),
                "authorization_bound": self.authorization is not None,
                "invocations_used": self.invocations_used,
                "replan_count": self.replan_count,
                "budget_remaining": self.budget_remaining(),
                "n_events": len(self.events),
                "n_executions": len(self.executions),
                "n_observations": len(self.observations),
                "stop_reason": self.stop_reason,
                "cancel_requested": self.cancel_requested,
                "pause_requested": self.pause_requested,
                "scanners_executed_any": any(e.scanners_executed for e in self.executions),
                "is_simulation": self.mode == "DRY_RUN",
                "frozen_adapter_sha256": self.frozen_adapter_sha256,
                "created_at": self.created_at,
            }


class AutonomousSessionStore:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._sessions: dict[str, AutonomousSession] = {}

    def clear(self) -> None:
        with self._lock:
            self._sessions.clear()

    def create(
        self,
        *,
        objective: str,
        operator_id: str,
        mode: Mode = "DRY_RUN",
        target_url: str = LAB_TARGET,
        session_policy: dict[str, Any] | None = None,
    ) -> AutonomousSession:
        if target_url.rstrip("/") != LAB_TARGET.rstrip("/"):
            raise ValueError(f"target_must_be_lab_only:{target_url}")
        sid = f"auto_{uuid4().hex[:12]}"
        sess = AutonomousSession(
            session_id=sid,
            created_at=utc_now(),
            objective=objective,
            target_url=LAB_TARGET,
            mode=mode,
            operator_id=operator_id,
            session_policy=dict(session_policy or {}),
            status="CREATED",
        )
        sess.emit(
            "session.created",
            payload={
                "objective": objective,
                "mode": mode,
                "target_url": LAB_TARGET,
                "operator_id": operator_id,
            },
        )
        with self._lock:
            self._sessions[sid] = sess
        return sess

    def get(self, session_id: str) -> AutonomousSession | None:
        with self._lock:
            return self._sessions.get(session_id)

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            return [s.to_status() for s in self._sessions.values()]


STORE = AutonomousSessionStore()
