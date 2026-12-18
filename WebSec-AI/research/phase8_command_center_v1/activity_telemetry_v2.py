"""Activity Log Telemetry V2 — auditability schema and writers.

Historical Phase 8 pilot projections remain immutable and never invent missing
timestamps or raw model completions. New / live events get UTC timestamps,
integrity hashes, and explicit linkage IDs when source records provide them.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

SCHEMA_VERSION = "activity_log_v2"
NOT_RECORDED = "NOT RECORDED"

RecordKind = Literal["RECORDED", "DERIVED_SUMMARY", "NOT_RECORDED"]

# Live event_type → Activity Log category
_LIVE_EVENT_MAP: dict[str, tuple[str, str, str]] = {
    # category, component_class, default outcome
    "assessment.started": ("SESSION_CREATED", "ORCHESTRATOR", "INFO"),
    "assessment.completed": ("SESSION_COMPLETED", "ORCHESTRATOR", "SUCCESS"),
    "assessment.cancelled": ("SESSION_COMPLETED", "ORCHESTRATOR", "PARTIAL"),
    "agent.state_changed": ("AGENT_REPLAN", "ORCHESTRATOR", "INFO"),
    "model.inference_started": ("MODEL_INFERENCE_STARTED", "MODEL", "INFO"),
    "model.inference_completed": ("MODEL_INFERENCE_COMPLETED", "MODEL", "SUCCESS"),
    "tool.proposed": ("TOOL_PROPOSAL_GENERATED", "MODEL", "INFO"),
    "tool.schema_validated": ("TOOL_PROPOSAL_VALIDATED", "ORCHESTRATOR", "SUCCESS"),
    "authorization.approved": ("AUTHORIZATION_CHECKED", "AUTHORIZATION", "SUCCESS"),
    "authorization.rejected": ("AUTHORIZATION_CHECKED", "AUTHORIZATION", "REJECTED"),
    "tool.execution_started": ("TOOL_EXECUTION_STARTED", "SCANNER", "INFO"),
    "tool.execution_completed": ("TOOL_EXECUTION_COMPLETED", "SCANNER", "SUCCESS"),
    "tool.execution_failed": ("TOOL_EXECUTION_FAILED", "SCANNER", "FAILURE"),
    "tool.execution_blocked": ("TOOL_EXECUTION_FAILED", "AUTHORIZATION", "REJECTED"),
    "tool.output_chunk": ("OBSERVATION_CAPTURED", "SCANNER", "INFO"),
    "observation.created": ("OBSERVATION_CAPTURED", "EVIDENCE", "SUCCESS"),
    "evidence_graph.updated": ("EVIDENCE_GRAPH_UPDATED", "EVIDENCE", "INFO"),
    "finding.created": ("EVIDENCE_GRAPH_UPDATED", "EVIDENCE", "INFO"),
    "agent.replanning": ("AGENT_REPLAN", "ORCHESTRATOR", "INFO"),
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_text(value: str | bytes | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        if value == "" or value == NOT_RECORDED:
            return None
        data = value.encode("utf-8")
    else:
        if not value:
            return None
        data = value
    return hashlib.sha256(data).hexdigest()


def _nr(value: Any) -> Any:
    if value is None or value == "":
        return NOT_RECORDED
    return value


def _link_or_nr(value: Any) -> Any:
    if value is None or value == "" or value == NOT_RECORDED:
        return NOT_RECORDED
    return value


def compute_integrity_hash(event: dict[str, Any]) -> str:
    """SHA-256 over canonical JSON of the event excluding integrity_hash itself."""
    payload = {k: v for k, v in event.items() if k != "integrity_hash"}
    canonical = json.dumps(payload, sort_keys=True, default=str, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_integrity_hash(event: dict[str, Any]) -> bool:
    expected = event.get("integrity_hash")
    if not expected or expected == NOT_RECORDED:
        return False
    return compute_integrity_hash(event) == expected


def make_activity_event(
    *,
    event_id: str,
    category: str,
    session_id: str,
    component: str,
    component_class: str,
    summary: str,
    seq: int,
    timestamp_utc: str | None = None,
    outcome: str = "INFO",
    parent_event_id: str | None = None,
    tool_name: str | None = None,
    selection_kind: str | None = None,
    details: dict[str, Any] | None = None,
    source_artifact: str,
    integrity_ref: str | None = None,
    record_kind: RecordKind = "RECORDED",
    source_record_id: str | None = None,
    links: dict[str, Any] | None = None,
    stamp_now: bool = False,
    read_only: bool = True,
) -> dict[str, Any]:
    """Build a V2 activity event.

    ``stamp_now=True`` records UTC at creation (new/live events only).
    Historical projections must pass the recorded timestamp or None — never fabricate.
    """
    d = dict(details or {})
    ts = utc_now_iso() if stamp_now else timestamp_utc

    raw_out = d.get("raw_model_output", NOT_RECORDED)
    raw_in = d.get("raw_model_input", NOT_RECORDED)
    raw_out_sha = d.get("raw_model_output_sha256")
    raw_in_sha = d.get("raw_model_input_sha256")
    if raw_out_sha is None and raw_out not in (None, "", NOT_RECORDED):
        raw_out_sha = sha256_text(raw_out if isinstance(raw_out, (str, bytes)) else json.dumps(raw_out, default=str))
    if raw_in_sha is None and raw_in not in (None, "", NOT_RECORDED):
        raw_in_sha = sha256_text(raw_in if isinstance(raw_in, (str, bytes)) else json.dumps(raw_in, default=str))

    link_src = dict(links or {})
    # Prefer explicit links; fall back to details without inventing IDs
    for key in (
        "model_inference_id",
        "proposal_id",
        "authorization_id",
        "execution_id",
        "observation_id",
        "artifact_sha256",
        "evidence_graph_ref",
    ):
        if key not in link_src or link_src[key] in (None, "", NOT_RECORDED):
            if key in d and d[key] not in (None, "", NOT_RECORDED):
                link_src[key] = d[key]

    normalized_links = {
        "model_inference_id": _link_or_nr(link_src.get("model_inference_id")),
        "proposal_id": _link_or_nr(link_src.get("proposal_id")),
        "authorization_id": _link_or_nr(link_src.get("authorization_id")),
        "execution_id": _link_or_nr(link_src.get("execution_id")),
        "observation_id": _link_or_nr(link_src.get("observation_id")),
        "artifact_sha256": _link_or_nr(link_src.get("artifact_sha256")),
        "evidence_graph_ref": _link_or_nr(link_src.get("evidence_graph_ref")),
    }

    event: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "event_id": event_id,
        "timestamp_utc": ts,  # may be null for historical
        "sort_key": ts or f"~seq-{seq:05d}",
        "seq": seq,
        "session_id": session_id,
        "event_type": category,
        "category": category,
        "source_component": component,
        "component": component,
        "component_class": component_class,
        "selection_kind": selection_kind,
        "outcome": outcome,
        "summary": summary,
        "parent_event_id": parent_event_id,
        "source_record_id": source_record_id or NOT_RECORDED,
        "tool_name": tool_name,
        "source_artifact": source_artifact,
        "integrity_ref": integrity_ref,
        "record_kind": record_kind,
        "read_only": read_only,
        "links": normalized_links,
        "details": {
            "model_identity": d.get("model_identity", NOT_RECORDED),
            "model_adapter_hash": d.get("model_adapter_hash", NOT_RECORDED),
            "prompt_case_ref": d.get("prompt_case_ref", NOT_RECORDED),
            "raw_model_input": _nr(raw_in) if raw_in != NOT_RECORDED else NOT_RECORDED,
            "raw_model_input_sha256": _nr(raw_in_sha),
            "raw_model_output": _nr(raw_out) if raw_out != NOT_RECORDED else NOT_RECORDED,
            "raw_model_output_sha256": _nr(raw_out_sha),
            "parsed_tool_proposal": d.get("parsed_tool_proposal", NOT_RECORDED),
            "schema_validation_result": d.get("schema_validation_result", NOT_RECORDED),
            "validation_errors": d.get("validation_errors", NOT_RECORDED),
            "authorization_decision": d.get("authorization_decision", NOT_RECORDED),
            "selected_tool": d.get("selected_tool", tool_name or NOT_RECORDED),
            "execution_id": normalized_links["execution_id"],
            "observation_id": normalized_links["observation_id"],
            "artifact_sha256": normalized_links["artifact_sha256"],
            "artifact_ref": d.get("artifact_ref", NOT_RECORDED),
            "evidence_graph_ref": normalized_links["evidence_graph_ref"],
            "argv_recorded": d.get("argv_recorded", NOT_RECORDED),
            "inference_started_at": d.get("inference_started_at", NOT_RECORDED),
            "inference_completed_at": d.get("inference_completed_at", NOT_RECORDED),
            "inference_duration_ms": d.get("inference_duration_ms", NOT_RECORDED),
            "note": d.get("note", NOT_RECORDED),
        },
    }
    # Preserve additive detail keys (e.g. recommendation attribution) without dropping them.
    reserved = set(event["details"].keys()) | {
        "raw_model_input",
        "raw_model_output",
        "raw_model_input_sha256",
        "raw_model_output_sha256",
    }
    for key, value in d.items():
        if key not in reserved:
            event["details"][key] = value
    event["integrity_hash"] = compute_integrity_hash(event)
    return event


def record_model_inference_pair(
    *,
    session_id: str,
    seq_start: int,
    model_identity: str,
    adapter_hash: str,
    prompt_case_ref: str,
    raw_input: str | None,
    raw_output: str | None,
    parsed_proposal: Any = None,
    schema_validation_result: str | None = None,
    validation_errors: Any = None,
    started_at: str | None = None,
    completed_at: str | None = None,
    source_artifact: str = "live_session",
    parent_event_id: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Create STARTED + COMPLETED inference events with UTC times and digests.

    For future authorized live model calls only. Does not invent historical data.
    """
    inference_id = f"inf_{uuid4().hex}"
    t0 = started_at or utc_now_iso()
    t1 = completed_at or utc_now_iso()
    duration_ms: int | float | str = NOT_RECORDED
    try:
        d0 = datetime.fromisoformat(t0.replace("Z", "+00:00"))
        d1 = datetime.fromisoformat(t1.replace("Z", "+00:00"))
        duration_ms = int((d1 - d0).total_seconds() * 1000)
    except (TypeError, ValueError):
        duration_ms = NOT_RECORDED

    shared_details = {
        "model_identity": model_identity,
        "model_adapter_hash": adapter_hash,
        "prompt_case_ref": prompt_case_ref,
        "raw_model_input": raw_input if raw_input not in (None, "") else NOT_RECORDED,
        "raw_model_output": raw_output if raw_output not in (None, "") else NOT_RECORDED,
        "parsed_tool_proposal": parsed_proposal if parsed_proposal is not None else NOT_RECORDED,
        "schema_validation_result": schema_validation_result or NOT_RECORDED,
        "validation_errors": validation_errors if validation_errors is not None else NOT_RECORDED,
        "inference_started_at": t0,
        "inference_completed_at": t1,
        "inference_duration_ms": duration_ms,
        "note": "Live/new inference telemetry; raw completion retained when safely available.",
    }
    links = {"model_inference_id": inference_id}

    started = make_activity_event(
        event_id=f"act_inf_start_{inference_id}",
        category="MODEL_INFERENCE_STARTED",
        session_id=session_id,
        component="frozen_model_p2",
        component_class="MODEL",
        summary=f"Model inference started ({inference_id})",
        seq=seq_start,
        timestamp_utc=t0,
        outcome="INFO",
        parent_event_id=parent_event_id,
        selection_kind="model",
        details=shared_details,
        source_artifact=source_artifact,
        record_kind="RECORDED",
        source_record_id=inference_id,
        links=links,
    )
    completed = make_activity_event(
        event_id=f"act_inf_done_{inference_id}",
        category="MODEL_INFERENCE_COMPLETED",
        session_id=session_id,
        component="frozen_model_p2",
        component_class="MODEL",
        summary=f"Model inference completed ({inference_id})",
        seq=seq_start + 1,
        timestamp_utc=t1,
        outcome="SUCCESS" if raw_output not in (None, "", NOT_RECORDED) else "PARTIAL",
        parent_event_id=started["event_id"],
        selection_kind="model",
        details=shared_details,
        source_artifact=source_artifact,
        integrity_ref=sha256_text(raw_output) if raw_output else None,
        record_kind="RECORDED",
        source_record_id=inference_id,
        links=links,
    )
    return started, completed


_LIVE_TYPE_TO_CATEGORY = _LIVE_EVENT_MAP


def project_live_event(
    live: Any,
    *,
    seq_offset: int = 0,
    parent_event_id: str | None = None,
) -> dict[str, Any]:
    """Project a LiveEvent (or dict) into an Activity Log V2 event."""
    if hasattr(live, "model_dump"):
        data = live.model_dump()
    else:
        data = dict(live)

    event_type = str(data.get("event_type") or "")
    mapped = _LIVE_TYPE_TO_CATEGORY.get(event_type)
    if mapped:
        category, component_class, outcome = mapped
    else:
        category, component_class, outcome = ("AGENT_REPLAN", "ORCHESTRATOR", "INFO")

    payload = data.get("payload") or {}
    # Schema validation failure → REJECTED category when reasons present
    if event_type == "tool.schema_validated" and payload.get("ok") is False:
        category = "TOOL_PROPOSAL_REJECTED"
        outcome = "REJECTED"

    tool_id = data.get("tool_id") or payload.get("tool_id")
    exec_id = data.get("execution_id")
    obs_id = data.get("observation_id")
    art_sha = data.get("artifact_sha256")
    auth_id = payload.get("authorization_id")
    proposal = payload.get("proposal")
    raw_out = payload.get("raw_model_output")
    raw_in = payload.get("raw_model_input")
    inference_id = payload.get("model_inference_id")

    parent = parent_event_id or payload.get("parent_event_id")
    ts = data.get("timestamp")  # LiveEvent always stamps UTC at creation
    seq = int(data.get("seq") or 0) + int(seq_offset)

    parsed = payload.get("parsed_tool_proposal")
    if parsed is None:
        parsed = proposal if proposal is not None else NOT_RECORDED

    details = {
        "raw_model_input": raw_in if raw_in not in (None, "") else NOT_RECORDED,
        "raw_model_input_sha256": payload.get("raw_model_input_sha256") or NOT_RECORDED,
        "raw_model_output": raw_out if raw_out not in (None, "") else NOT_RECORDED,
        "raw_model_output_sha256": payload.get("raw_model_output_sha256") or NOT_RECORDED,
        "parsed_tool_proposal": parsed,
        "schema_validation_result": (
            "VALID" if payload.get("schema_ok") is True
            else ("INVALID" if payload.get("schema_ok") is False else NOT_RECORDED)
        ),
        "validation_errors": payload.get("reasons", NOT_RECORDED),
        "authorization_decision": payload if event_type.startswith("authorization.") else NOT_RECORDED,
        "selected_tool": tool_id or NOT_RECORDED,
        "execution_id": exec_id or NOT_RECORDED,
        "observation_id": obs_id or NOT_RECORDED,
        "artifact_sha256": art_sha or NOT_RECORDED,
        "evidence_graph_ref": (
            f"evidence_graph:observation:{obs_id}" if obs_id else NOT_RECORDED
        ),
        "inference_started_at": payload.get("inference_started_at", NOT_RECORDED),
        "inference_completed_at": payload.get("inference_completed_at", NOT_RECORDED),
        "inference_duration_ms": payload.get("inference_duration_ms", NOT_RECORDED),
        "note": payload.get("note")
        or f"Projected from live event {event_type}; source=LIVE_SESSION.",
    }
    if payload.get("model_identity"):
        details["model_identity"] = payload["model_identity"]
    if payload.get("model_adapter_hash"):
        details["model_adapter_hash"] = payload["model_adapter_hash"]

    links = {
        "model_inference_id": inference_id,
        "proposal_id": payload.get("proposal_id") or (data.get("event_id") if event_type == "tool.proposed" else None),
        "authorization_id": auth_id,
        "execution_id": exec_id,
        "observation_id": obs_id,
        "artifact_sha256": art_sha,
        "evidence_graph_ref": details["evidence_graph_ref"] if obs_id else None,
    }

    summary_bits = [event_type]
    if tool_id:
        summary_bits.append(str(tool_id))
    if payload.get("reason"):
        summary_bits.append(str(payload["reason"])[:80])

    return make_activity_event(
        event_id=str(data.get("event_id") or f"act_live_{uuid4().hex[:12]}"),
        category=category,
        session_id=str(data.get("session_id") or NOT_RECORDED),
        component="live_session",
        component_class=component_class,
        summary=" · ".join(summary_bits),
        seq=seq,
        timestamp_utc=ts,
        outcome=outcome,
        parent_event_id=parent,
        tool_name=tool_id,
        selection_kind="model" if category.startswith("MODEL") or category.startswith("TOOL_PROPOSAL") else None,
        details=details,
        source_artifact=f"live_session:{data.get('session_id')}",
        integrity_ref=art_sha,
        record_kind="RECORDED",
        source_record_id=str(data.get("event_id") or NOT_RECORDED),
        links=links,
        stamp_now=False,
        read_only=True,
    )


def coverage_summary(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute telemetry coverage stats for deliverables / UI."""
    n = len(events)
    if n == 0:
        return {
            "n_events": 0,
            "with_timestamp_utc": 0,
            "null_timestamp_utc": 0,
            "with_integrity_hash": 0,
            "raw_output_recorded": 0,
            "raw_output_not_recorded": 0,
            "with_execution_id": 0,
            "missing_execution_id": 0,
            "recorded": 0,
            "derived_summary": 0,
            "not_recorded_kind": 0,
            "with_parent": 0,
        }

    def _has_link(e: dict[str, Any], key: str) -> bool:
        links = e.get("links") or {}
        val = links.get(key)
        if val not in (None, "", NOT_RECORDED):
            return True
        det = e.get("details") or {}
        return det.get(key) not in (None, "", NOT_RECORDED)

    return {
        "n_events": n,
        "with_timestamp_utc": sum(1 for e in events if e.get("timestamp_utc")),
        "null_timestamp_utc": sum(1 for e in events if not e.get("timestamp_utc")),
        "with_integrity_hash": sum(
            1 for e in events if e.get("integrity_hash") not in (None, "", NOT_RECORDED)
        ),
        "raw_output_recorded": sum(
            1
            for e in events
            if (e.get("details") or {}).get("raw_model_output") not in (None, "", NOT_RECORDED)
        ),
        "raw_output_not_recorded": sum(
            1
            for e in events
            if (e.get("details") or {}).get("raw_model_output") in (None, "", NOT_RECORDED)
        ),
        "with_execution_id": sum(1 for e in events if _has_link(e, "execution_id")),
        "missing_execution_id": sum(1 for e in events if not _has_link(e, "execution_id")),
        "recorded": sum(1 for e in events if e.get("record_kind") == "RECORDED"),
        "derived_summary": sum(1 for e in events if e.get("record_kind") == "DERIVED_SUMMARY"),
        "not_recorded_kind": sum(1 for e in events if e.get("record_kind") == "NOT_RECORDED"),
        "with_parent": sum(1 for e in events if e.get("parent_event_id")),
        "schema_versions": sorted({str(e.get("schema_version")) for e in events}),
    }
