"""Phase 8.30 / 9.1 — Command Center event stream from backend workflow events."""

from __future__ import annotations

from typing import Any

from research.autonomous_execution_v1.events import utc_now

PANEL_CHANNELS = (
    "ai_brain",
    "tool_center",
    "target_lab",
    "evidence_center",
    "findings_panel",
    "human_approval",
    "activity_log",
    "reports",
)

_BACKEND_CHANNEL = {
    "authorization.bound": "target_lab",
    "authorization.tool_allowed": "target_lab",
    "authorization.tool_denied": "human_approval",
    "authorization.checked": "target_lab",
    "proposal.created": "ai_brain",
    "proposal.authorized": "ai_brain",
    "proposal.denied": "human_approval",
    "proposal.result_fed_back": "ai_brain",
    "model.decision": "ai_brain",
    "model.evidence_analysis": "ai_brain",
    "human.evidence_review_progress": "human_approval",
    "agent.initialized": "ai_brain",
    "agent.replanned": "ai_brain",
    "assessment.completed": "reports",
    "assessment.blocked": "human_approval",
    "tool.execution_started": "tool_center",
    "tool.execution_completed": "tool_center",
    "tool.executed": "tool_center",
    "tool.execution_failed": "tool_center",
    "tool.evidence_persistence_failed": "evidence_center",
    "observation.captured": "evidence_center",
    "evidence.analyzed": "evidence_center",
    "finding.created": "findings_panel",
    "ooda.observe": "evidence_center",
    "ooda.orient": "ai_brain",
    "ooda.decide": "ai_brain",
    "ooda.act": "tool_center",
    "ooda.replan": "ai_brain",
}


def build_event_stream(
    *,
    auth_events: list[dict[str, Any]],
    ooda: dict[str, Any],
    verification: dict[str, Any],
    report: dict[str, Any],
    assessment_activity: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    stream: list[dict[str, Any]] = []
    n_from_backend = 0

    def push(
        channel: str,
        event_type: str,
        summary: str,
        payload: dict[str, Any] | None = None,
        *,
        backend_event_id: str | None = None,
        originated_from_backend: bool = False,
        timestamp: str | None = None,
    ) -> None:
        stream.append(
            {
                "channel": channel,
                "event_type": event_type,
                "summary": summary,
                "timestamp": timestamp or utc_now(),
                "payload": payload or {},
                "source": "phase8_agent_v1_backend",
                "synthetic_ui_only": False,
                "originated_from_backend_workflow": originated_from_backend,
                "backend_event_id": backend_event_id,
            }
        )

    # 1) Actual backend auth/orchestrator events (primary)
    for ev in auth_events or []:
        et = str(ev.get("event_type") or "")
        channel = _BACKEND_CHANNEL.get(et, "activity_log")
        payload = dict(ev.get("payload") or {})
        push(
            channel,
            et,
            et,
            payload,
            backend_event_id=ev.get("event_id"),
            originated_from_backend=True,
            timestamp=ev.get("timestamp"),
        )
        n_from_backend += 1

    # 2) Assessment activity mirror (CC API compatible)
    for act in assessment_activity or []:
        push(
            "activity_log",
            str(act.get("event_type") or "activity"),
            str(act.get("summary") or ""),
            dict(act.get("payload") or {}),
            backend_event_id=act.get("event_id"),
            originated_from_backend=True,
            timestamp=act.get("timestamp"),
        )
        n_from_backend += 1

    # 3) Derived panel summaries (still backed by workflow artifacts)
    for item in verification.get("human_review_queue") or []:
        push("human_approval", "review.queued", "Finding needs human review", item)
    for f in verification.get("findings") or []:
        push(
            "findings_panel",
            "finding.upsert",
            f.get("title") or f.get("finding_id"),
            {
                "finding_id": f.get("finding_id"),
                "verification_status": f.get("verification_status"),
                "severity": f.get("severity"),
                "observation_reference": f.get("observation_reference"),
                "raw_evidence_reference": f.get("raw_evidence_reference"),
            },
        )
    push(
        "reports",
        "report.ready",
        "Security report generated",
        {
            "schema": report.get("schema_version"),
            "n_evidence_refs": len(report.get("7_evidence") or []),
        },
    )
    push(
        "activity_log",
        "stream.complete",
        f"{len(stream)} events ({n_from_backend} backend-originated)",
        {"n": len(stream), "n_backend_originated": n_from_backend},
    )

    by_channel: dict[str, int] = {}
    for ev in stream:
        by_channel[ev["channel"]] = by_channel.get(ev["channel"], 0) + 1

    return {
        "schema_version": "websec_phase9_1_cc_event_stream_v1.0.0",
        "created_at": utc_now(),
        "panels": list(PANEL_CHANNELS),
        "n_events": len(stream),
        "n_backend_originated": n_from_backend,
        "events_by_channel": by_channel,
        "events": stream,
        "ooda_multi_step": ooda.get("multi_step"),
        "note": "Primary events originate from backend auth/orchestrator/assessment activity.",
    }
