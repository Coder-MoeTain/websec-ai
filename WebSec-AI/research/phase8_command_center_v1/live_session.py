"""In-memory live assessment sessions with append-only event logs."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from research.authorization_v1.schema import AgentAuthorization
from research.phase8_command_center_v1.live_events import LiveEvent, new_event
from src.web.command_center.live_policy import (
    default_lab_target_url,
    default_max_tool_invocations,
    live_infer_feature_enabled,
    live_scan_feature_enabled,
)

SessionStatus = str  # CREATED|AUTHORIZED|RUNNING|BLOCKED|COMPLETED|CANCELLED|FAILED


def live_scan_gate_open() -> bool:
    """Feature gate from config/default.yaml + WEBSEC_CC_ALLOW_LIVE_SCAN override.

    Feature-enabled does not authorize execution — authorization_v1 is still required.
    """
    return live_scan_feature_enabled()


def live_infer_gate_open() -> bool:
    """GPU live inference gate — remains disabled unless explicitly enabled."""
    return live_infer_feature_enabled()


@dataclass
class LiveExecutionRecord:
    execution_id: str
    tool_id: str
    status: str
    started_at: str | None = None
    completed_at: str | None = None
    exit_code: int | None = None
    version: str | None = None
    observation_id: str | None = None
    artifact_sha256: str | None = None
    stdout: bytes = b""
    stderr: bytes = b""
    argv: list[str] = field(default_factory=list)
    is_mock: bool = False
    error: str | None = None


@dataclass
class LiveSession:
    session_id: str
    assessment_id: str
    status: SessionStatus
    created_at: str
    target_url: str
    objective: str
    user_approval_ref: str
    user_approval_provenance: dict[str, Any]
    authorization: AgentAuthorization | None = None
    events: list[LiveEvent] = field(default_factory=list)
    executions: dict[str, LiveExecutionRecord] = field(default_factory=dict)
    findings: list[dict[str, Any]] = field(default_factory=list)
    evidence_nodes: list[dict[str, Any]] = field(default_factory=list)
    evidence_edges: list[dict[str, Any]] = field(default_factory=list)
    cancel_requested: bool = False
    brain_state: str = "IDLE"
    current_tool: str | None = None
    completed_tools: list[str] = field(default_factory=list)
    failed_tools: list[str] = field(default_factory=list)
    progress_percent: int | None = None
    mode: str = "LIVE_SESSION"
    notes: list[str] = field(default_factory=list)
    _lock: threading.RLock = field(default_factory=threading.RLock)

    def emit(self, event_type: str, **kwargs: Any) -> LiveEvent:
        with self._lock:
            seq = len(self.events) + 1
            ev = new_event(self.session_id, event_type, seq=seq, **kwargs)  # type: ignore[arg-type]
            self.events.append(ev)
            return ev

    def events_since(self, since_seq: int = 0) -> list[LiveEvent]:
        with self._lock:
            return [e for e in self.events if e.seq > since_seq]

    def to_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "session_id": self.session_id,
                "assessment_id": self.assessment_id,
                "status": self.status,
                "mode": self.mode,
                "created_at": self.created_at,
                "target_url": self.target_url,
                "objective": self.objective,
                "user_approval_ref": self.user_approval_ref,
                "live_session_authorized": bool(
                    self.authorization
                    and not self.authorization.revoked
                    and not self.authorization.is_expired()
                ),
                "authorization_id": self.authorization.authorization_id if self.authorization else None,
                "brain_state": self.brain_state,
                "current_tool": self.current_tool,
                "completed_tools": list(self.completed_tools),
                "failed_tools": list(self.failed_tools),
                "n_events": len(self.events),
                "n_executions": len(self.executions),
                "n_findings": len(self.findings),
                "progress_percent": self.progress_percent,
                "cancel_requested": self.cancel_requested,
                "live_scan_gate_open": live_scan_gate_open(),
                "live_infer_gate_open": live_infer_gate_open(),
                "notes": list(self.notes),
            }


class LiveSessionStore:
    def __init__(self) -> None:
        self._sessions: dict[str, LiveSession] = {}
        self._lock = threading.RLock()

    def create(
        self,
        *,
        target_url: str,
        objective: str,
        user_approval_ref: str,
        user_approval_provenance: dict[str, Any] | None = None,
    ) -> LiveSession:
        sid = f"sess_live_{uuid4().hex[:16]}"
        asmt = f"asmt_live_{uuid4().hex[:16]}"
        now = datetime.now(timezone.utc).isoformat()
        sess = LiveSession(
            session_id=sid,
            assessment_id=asmt,
            status="CREATED",
            created_at=now,
            target_url=target_url.rstrip("/") if target_url.endswith("/") and target_url.count("/") > 2 else target_url,
            objective=objective,
            user_approval_ref=user_approval_ref,
            user_approval_provenance=user_approval_provenance
            or {
                "source": "command_center_ui",
                "timestamp": now,
                "target": target_url,
            },
        )
        with self._lock:
            self._sessions[sid] = sess
        return sess

    def get(self, session_id: str) -> LiveSession | None:
        with self._lock:
            return self._sessions.get(session_id)

    def list_sessions(self) -> list[dict[str, Any]]:
        with self._lock:
            return [s.to_status() for s in self._sessions.values()]


STORE = LiveSessionStore()


def default_web_lab_authorization(
    *,
    session_id: str,
    approval_ref: str,
    target_url: str | None = None,
    owner: str = "lab_owner",
    ttl_hours: float = 2.0,
    allow_real_scanner_execution: bool = False,
) -> AgentAuthorization:
    """Build a fresh session-bound auth for the exact local lab.

    Never reuses historical pilot authorization IDs. Does not grant itself from the LLM.
    ``allow_real_scanner_execution`` remains false unless the operator explicitly sets it.
    """
    now = datetime.now(timezone.utc)
    url = (target_url or default_lab_target_url()).rstrip("/")
    return AgentAuthorization(
        authorization_id=f"authz_{uuid4().hex}",
        approval_ref=approval_ref,
        owner=owner,
        issuer="user",
        session_id=session_id,
        approved_ips=["127.0.0.1"],
        approved_hostnames=[],
        approved_urls=[url],
        approved_cidrs=[],
        approved_ports=[3000],
        approved_tool_ids=["nmap_scan", "zap_passive_or_active", "nuclei_scan"],
        permitted_action_classes=[
            "network_discovery",
            "passive_web",
            "template_web_safe",
            "detect",
        ],
        permitted_intensity="passive",
        allow_real_scanner_execution=allow_real_scanner_execution,
        max_timeout_seconds=420.0,
        max_tool_invocations=default_max_tool_invocations(),
        max_wall_seconds=2400.0,
        expires_at=(now + timedelta(hours=ttl_hours)).isoformat(),
        created_at=now.isoformat(),
        user_approval_provenance={
            "source": "command_center_explicit_user_approval",
            "target": url,
            "timestamp": now.isoformat(),
            "reuse_historical_authorization": False,
        },
        notes=(
            "Exact local lab only (http://127.0.0.1:3000). "
            "Fresh session-bound authorization_v1; historical pilot grants must not be reused. "
            "Feature-enabled live scan does not imply execution authorization."
        ),
    )
