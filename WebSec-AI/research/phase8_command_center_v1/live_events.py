"""Versioned live assessment event schema (Phase 8 Command Center)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

EventType = Literal[
    "assessment.started",
    "assessment.blocked",
    "agent.state_changed",
    "model.inference_started",
    "model.inference_completed",
    "tool.proposed",
    "tool.schema_validated",
    "authorization.approved",
    "authorization.rejected",
    "tool.execution_started",
    "tool.output_chunk",
    "tool.execution_completed",
    "tool.execution_failed",
    "tool.execution_blocked",
    "observation.created",
    "evidence_graph.updated",
    "finding.created",
    "finding.batch_updated",
    "finding.recheck_requested",
    "agent.replanning",
    "assessment.completed",
    "assessment.cancelled",
]


class LiveEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = "websec_cc_live_event_v1.0.0"
    event_id: str = Field(default_factory=lambda: f"evt_{uuid4().hex}")
    seq: int = 0
    session_id: str
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    event_type: EventType
    execution_id: str | None = None
    tool_id: str | None = None
    observation_id: str | None = None
    artifact_sha256: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    source: Literal["LIVE_SESSION"] = "LIVE_SESSION"
    recorded: bool = False  # never true for live session events


def new_event(
    session_id: str,
    event_type: EventType,
    *,
    seq: int,
    payload: dict[str, Any] | None = None,
    tool_id: str | None = None,
    execution_id: str | None = None,
    observation_id: str | None = None,
    artifact_sha256: str | None = None,
) -> LiveEvent:
    return LiveEvent(
        session_id=session_id,
        seq=seq,
        event_type=event_type,
        payload=payload or {},
        tool_id=tool_id,
        execution_id=execution_id,
        observation_id=observation_id,
        artifact_sha256=artifact_sha256,
    )
