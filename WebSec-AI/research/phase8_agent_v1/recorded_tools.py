"""Replay scanner results recorded in an earlier real run, so several models get identical evidence.

No scanner is started. Rows are marked RECORDED_REPLAY and never counted as a new real scan.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from research.autonomous_execution_v1.events import utc_now
from research.phase8_agent_v1.tool_execution import ToolExecutionService


class RecordedToolExecutionService(ToolExecutionService):
    def __init__(self, *args: Any, recorded_findings: list[dict[str, Any]], **kwargs: Any):
        super().__init__(*args, **kwargs)
        self._recorded: dict[str, list[dict[str, Any]]] = {}
        for row in recorded_findings:
            if not row.get("is_simulation"):
                self._recorded.setdefault(str(row["tool_id"]), []).append(row)

    def execute(
        self,
        tool_id: str,
        *,
        arguments: dict[str, Any] | None = None,
        dry_run: bool = True,
        cancel_requested: bool = False,
        authorization_gate: dict[str, Any] | None = None,
        proposal_id: str | None = None,
    ) -> dict[str, Any]:
        if cancel_requested or self.auth.state.cancelled:
            return {"ok": False, "error": "cancelled", "tool_id": tool_id}
        if not (authorization_gate or {}).get("allowed"):
            return {"ok": False, "error": "authorization_gate_required_before_execution", "tool_id": tool_id}
        if not dry_run:
            return {"ok": False, "error": "recorded_replay_never_runs_live", "tool_id": tool_id}
        rows = self._recorded.get(tool_id)
        if not rows:
            return {"ok": False, "error": "no_recorded_result_for_tool", "tool_id": tool_id}

        self.auth.record_tool_call()
        first, now = rows[0], utc_now()
        row = {
            "schema_version": "websec_recorded_execution_v1.0.0",
            "ok": True,
            "tool_ran_ok": True,
            "execution_id": f"exec_{uuid4().hex[:16]}",
            "recorded_execution_id": first.get("execution_id"),
            "recorded_at": first.get("timestamp"),
            "observation_id": first.get("observation_reference"),
            "artifact_sha256": first.get("raw_evidence_reference"),
            "tool_id": tool_id,
            "arguments": dict(arguments or {}),
            "stdout": "",
            "stderr": "",
            "exit_code": 0,
            "is_simulation": False,
            "scanners_executed": False,
            "status": "RECORDED_REPLAY",
            "authorization_id": authorization_gate.get("authorization_id"),
            "authorization_enforced": True,
            "proposal_id": proposal_id,
            "started_at": now,
            "finished_at": now,
            # The nested raw alert repeats the same fields and would triple the planner's prompt.
            "findings_hint": [{k: v for k, v in r["details"].items() if k != "details"} for r in rows],
            # The original run stored this evidence; the reference above points to it.
            "cas_persisted": True,
            "evidence_persistence_failed": False,
            "partial_execution": False,
            "recovery": None,
        }
        self.executions.append(row)
        self.auth.state.emit(
            "tool.executed", execution_id=row["execution_id"], tool_id=tool_id, status=row["status"], scanners_executed=False
        )
        return row
