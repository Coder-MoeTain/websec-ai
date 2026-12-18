"""Phase 8.32 — Recovery & Reliability helpers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from uuid import uuid4

from research.autonomous_execution_v1.events import utc_now


def save_checkpoint(state: dict[str, Any], path: Path) -> dict[str, Any]:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": "websec_phase8_32_checkpoint_v1.0.0",
        "checkpoint_id": f"ckpt_{uuid4().hex[:12]}",
        "saved_at": utc_now(),
        "state": state,
    }
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return {"ok": True, "path": str(path), "checkpoint_id": payload["checkpoint_id"]}


def load_checkpoint(path: Path) -> dict[str, Any]:
    path = Path(path)
    if not path.is_file():
        return {"ok": False, "error": "checkpoint_not_found"}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {"ok": True, "checkpoint": data}


def prevent_duplicate_execution(
    prior_executions: list[dict[str, Any]],
    tool_id: str,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    for e in prior_executions:
        if e.get("tool_id") == tool_id and e.get("arguments") == arguments and e.get("ok"):
            return {
                "duplicate": True,
                "prior_execution_id": e.get("execution_id"),
                "action": "skip",
            }
    return {"duplicate": False, "action": "allow"}


def build_reliability_pack(
    *,
    ooda: dict[str, Any],
    checkpoint_path: Path | None = None,
) -> dict[str, Any]:
    failed = list(ooda.get("failed") or [])
    executions = list(ooda.get("executions") or [])
    evidence_identities = [
        {
            "execution_id": e.get("execution_id"),
            "observation_id": e.get("observation_id"),
            "artifact_sha256": e.get("artifact_sha256"),
            "artifact_ref": e.get("artifact_ref"),
            "tool_id": e.get("tool_id"),
            "cas_persisted": bool(e.get("cas_persisted")),
            "evidence_persistence_failed": bool(e.get("evidence_persistence_failed")),
            "partial_execution": bool(e.get("partial_execution")),
            "authorization_id": e.get("authorization_id"),
            "proposal_id": e.get("proposal_id"),
            "recovery": e.get("recovery"),
        }
        for e in executions
    ]
    ckpt = None
    if checkpoint_path is not None:
        ckpt = save_checkpoint(
            {
                "completed_tools": ooda.get("completed_tools"),
                "n_executions": len(executions),
                "failed": failed,
                "evidence_identities": evidence_identities,
                "ooda_evidence": list(ooda.get("evidence") or []),
            },
            checkpoint_path,
        )
    return {
        "schema_version": "websec_phase8_32_reliability_v1.0.0",
        "created_at": utc_now(),
        "tool_crash_recovery": "replan_skips_failed_tool",
        "session_resume": bool(ckpt and ckpt.get("ok")),
        "checkpoint": ckpt,
        "duplicate_execution_prevention": True,
        "partial_artifact_recovery": "delegate_phase8_20_evidence_gap_remediation",
        "agent_timeout": "per_tool_timeout_via_auth_budget",
        "cancellation": "auth_controller.cancel",
        "failed_task_retry": "single_skip_then_continue",
        "audit_event_continuity": True,
        "n_failed": len(failed),
        "n_executions": len(executions),
        "evidence_identities": evidence_identities,
        "preserves_execution_and_evidence_identity": True,
    }
