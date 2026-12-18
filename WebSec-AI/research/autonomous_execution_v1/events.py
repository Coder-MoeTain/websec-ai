"""Versioned autonomous agent events."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

EventType = Literal[
    "session.created",
    "session.mode_set",
    "authorization.bound",
    "authorization.rejected",
    "agent.state_changed",
    "agent.reasoning",
    "tool.proposed",
    "tool.schema_validated",
    "tool.policy_validated",
    "tool.authorization_checked",
    "tool.execution_started",
    "tool.execution_finished",
    "observation.captured",
    "evidence.updated",
    "agent.evaluated",
    "agent.replan",
    "session.paused",
    "session.resumed",
    "session.cancelled",
    "session.completed",
    "session.blocked",
    "budget.exhausted",
]

SCHEMA_VERSION = "websec_autonomous_event_v1.0.0"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_event(
    session_id: str,
    event_type: EventType | str,
    *,
    seq: int,
    brain_state: str | None = None,
    tool_id: str | None = None,
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "event_id": f"aev_{uuid4().hex[:12]}",
        "session_id": session_id,
        "event_type": event_type,
        "seq": seq,
        "timestamp_utc": utc_now(),
        "brain_state": brain_state,
        "tool_id": tool_id,
        "payload": payload or {},
        "is_simulation": None,  # filled by caller when known
    }
