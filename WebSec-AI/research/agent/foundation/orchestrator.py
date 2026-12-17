"""Deterministic assessment orchestrator — dry-run / fail-closed; no unrestricted autonomy."""

from __future__ import annotations

import threading
import time
from typing import Any
from uuid import uuid4

from research.agent.foundation.adapters.base import get_adapter
from research.agent.foundation.planner import StructuredToolPlanner
from research.agent.foundation.registry import ToolRegistry, get_default_registry
from research.agent.foundation.report_builder import build_structured_report
from research.agent.foundation.schemas import (
    AuditEvent,
    ExecutionMode,
    ExecutionState,
    NormalizedResult,
    StructuredAssessmentReport,
    ToolPlan,
)


class AssessmentOrchestrator:
    def __init__(
        self,
        registry: ToolRegistry | None = None,
        planner: StructuredToolPlanner | None = None,
        *,
        max_retries: int = 1,
        default_timeout_s: float = 30.0,
    ):
        self.registry = registry or get_default_registry()
        self.planner = planner or StructuredToolPlanner(self.registry)
        self.max_retries = max(0, max_retries)
        self.default_timeout_s = default_timeout_s
        self._sessions: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    def _audit(self, request_id: str, assessment_id: str, event_type: str, state: ExecutionState | None, **detail: Any) -> AuditEvent:
        return AuditEvent(
            request_id=request_id,
            assessment_id=assessment_id,
            event_type=event_type,
            state=state,
            detail=detail,
        )

    def create_session(self, query: str, *, plan: ToolPlan | None = None) -> dict[str, Any]:
        assessment_id = uuid4().hex
        tool_plan = plan or self.planner.plan(query)
        tool_plan = self.planner.validate_plan(tool_plan)
        cancel = threading.Event()
        session = {
            "assessment_id": assessment_id,
            "request_id": tool_plan.request_id,
            "query": query,
            "plan": tool_plan,
            "state": ExecutionState.PLANNED if not tool_plan.rejected else ExecutionState.FAILED,
            "cancel": cancel,
            "results": [],
            "raw_outputs": {},
            "audit": [
                self._audit(
                    tool_plan.request_id,
                    assessment_id,
                    "session_created",
                    ExecutionState.PLANNED,
                    rejected=tool_plan.rejected,
                    errors=tool_plan.validation_errors,
                )
            ],
            "report": None,
        }
        with self._lock:
            self._sessions[assessment_id] = session
        return self.get_status(assessment_id)

    def get_status(self, assessment_id: str) -> dict[str, Any]:
        with self._lock:
            s = self._sessions.get(assessment_id)
        if not s:
            return {"ok": False, "error": "unknown_assessment"}
        def _dump(obj: Any) -> Any:
            if hasattr(obj, "model_dump"):
                try:
                    return obj.model_dump(mode="json")
                except TypeError:
                    return obj.model_dump()
            return obj

        return {
            "ok": True,
            "assessment_id": s["assessment_id"],
            "request_id": s["request_id"],
            "state": s["state"].value if isinstance(s["state"], ExecutionState) else s["state"],
            "plan": _dump(s["plan"]),
            "n_results": len(s["results"]),
            "audit_events": [_dump(e) for e in s["audit"]],
            "cancelled": s["cancel"].is_set(),
            "report": _dump(s["report"]) if s.get("report") else None,
        }

    def cancel(self, assessment_id: str) -> dict[str, Any]:
        with self._lock:
            s = self._sessions.get(assessment_id)
            if not s:
                return {"ok": False, "error": "unknown_assessment"}
            s["cancel"].set()
            s["state"] = ExecutionState.CANCELLED
            s["audit"].append(
                self._audit(s["request_id"], assessment_id, "cancel_requested", ExecutionState.CANCELLED)
            )
        return self.get_status(assessment_id)

    def run_dry(
        self,
        query: str,
        *,
        plan: ToolPlan | None = None,
        force_live: bool = False,
    ) -> dict[str, Any]:
        """Execute a validated plan in dry-run / read-only mode. Live active always blocked."""
        status = self.create_session(query, plan=plan)
        assessment_id = status["assessment_id"]
        return self.execute_session(assessment_id, force_live=force_live)

    def execute_session(self, assessment_id: str, *, force_live: bool = False) -> dict[str, Any]:
        with self._lock:
            s = self._sessions.get(assessment_id)
            if not s:
                return {"ok": False, "error": "unknown_assessment"}
            plan: ToolPlan = s["plan"]
            cancel: threading.Event = s["cancel"]

        if plan.rejected:
            with self._lock:
                s["state"] = ExecutionState.FAILED
                s["audit"].append(
                    self._audit(s["request_id"], assessment_id, "plan_rejected", ExecutionState.FAILED, errors=plan.validation_errors)
                )
                s["report"] = build_structured_report(s, findings=[])
            return self.get_status(assessment_id)

        with self._lock:
            s["state"] = ExecutionState.VALIDATED
            s["audit"].append(self._audit(s["request_id"], assessment_id, "plan_validated", ExecutionState.VALIDATED))

        completed_steps: set[str] = set()
        findings: list[NormalizedResult] = []

        # Topological-ish: honor dependencies; bounded retries
        pending = list(plan.ordered_steps)
        safety_counter = 0
        while pending and safety_counter < len(plan.ordered_steps) * 3:
            safety_counter += 1
            if cancel.is_set():
                with self._lock:
                    s["state"] = ExecutionState.CANCELLED
                    s["audit"].append(self._audit(s["request_id"], assessment_id, "cancelled", ExecutionState.CANCELLED))
                    s["report"] = build_structured_report(s, findings=findings)
                return self.get_status(assessment_id)

            progress = False
            still: list = []
            for step in pending:
                if any(dep not in completed_steps for dep in step.dependencies):
                    still.append(step)
                    continue
                progress = True
                definition = self.registry.get(step.selected_tool)
                if not definition:
                    findings.append(
                        NormalizedResult(
                            assessment_id=assessment_id,
                            request_id=s["request_id"],
                            tool_id=step.selected_tool,
                            domain=plan.domain or __import__("research.agent.foundation.schemas", fromlist=["Domain"]).Domain.PLATFORM,
                            observation="Unknown tool at execution time",
                            finding_type="error",
                            severity="none",
                            confidence=0.0,
                            source="orchestrator",
                            execution_status=ExecutionState.FAILED,
                            limitations=["unknown_tool"],
                        )
                    )
                    completed_steps.add(step.step_id)
                    continue

                adapter = get_adapter(definition.adapter_id)
                if adapter is None:
                    with self._lock:
                        s["audit"].append(
                            self._audit(
                                s["request_id"],
                                assessment_id,
                                "adapter_missing",
                                ExecutionState.FAILED,
                                tool_id=definition.tool_id,
                            )
                        )
                    findings.append(
                        NormalizedResult(
                            assessment_id=assessment_id,
                            request_id=s["request_id"],
                            tool_id=definition.tool_id,
                            domain=definition.domain,
                            observation="No adapter bound",
                            finding_type="error",
                            source="orchestrator",
                            execution_status=ExecutionState.FAILED,
                            limitations=["adapter_not_bound"],
                        )
                    )
                    completed_steps.add(step.step_id)
                    continue

                # Mode selection: never LIVE for active tools in 6.26
                mode = step.execution_mode
                if definition.active_scan:
                    if force_live or mode == ExecutionMode.LIVE:
                        mode = ExecutionMode.LIVE  # will be blocked by adapter
                    else:
                        mode = ExecutionMode.DRY_RUN

                with self._lock:
                    s["state"] = ExecutionState.AWAITING_AUTHORIZATION if definition.active_scan and force_live else (
                        ExecutionState.DRY_RUN if definition.active_scan else ExecutionState.EXECUTING
                    )
                    s["audit"].append(
                        self._audit(
                            s["request_id"],
                            assessment_id,
                            "step_start",
                            s["state"],
                            step_id=step.step_id,
                            tool_id=definition.tool_id,
                            mode=mode.value,
                        )
                    )

                result = None
                last_err = None
                for attempt in range(self.max_retries + 1):
                    if cancel.is_set():
                        break
                    timeout = definition.timeout or self.default_timeout_s
                    t0 = time.perf_counter()
                    try:
                        # Soft timeout: adapters are local/dry; we still record overrun
                        result = adapter.execute(
                            definition,
                            step.validated_arguments,
                            mode=mode,
                            cancel_flag=cancel,
                        )
                        if (time.perf_counter() - t0) > timeout and result and result.state not in {
                            ExecutionState.BLOCKED,
                            ExecutionState.CANCELLED,
                        }:
                            result.limitations = list(result.limitations) + [f"soft_timeout_exceeded:{timeout}s"]
                        break
                    except Exception as exc:  # noqa: BLE001
                        last_err = f"{type(exc).__name__}: {exc}"
                        time.sleep(0.05)

                if cancel.is_set():
                    with self._lock:
                        s["state"] = ExecutionState.CANCELLED
                        s["report"] = build_structured_report(s, findings=findings)
                    return self.get_status(assessment_id)

                if result is None:
                    result_state = ExecutionState.FAILED
                    observation = last_err or "execution_failed"
                    raw = {"error": last_err}
                    is_mock = False
                    contacted = False
                    limitations = ["retry_exhausted"]
                    ok = False
                else:
                    result_state = result.state
                    observation = result.observation
                    raw = result.raw_output
                    is_mock = result.is_mock
                    contacted = result.contacted_external_target
                    limitations = list(result.limitations)
                    ok = result.ok
                    if result.error:
                        limitations.append(result.error)

                # Integrity: dry-run must not contact targets
                if is_mock or result_state == ExecutionState.DRY_RUN:
                    if contacted:
                        result_state = ExecutionState.FAILED
                        limitations.append("dry_run_integrity_violation:contacted_external_target")
                        ok = False

                # Active live always blocked path
                if definition.active_scan and mode == ExecutionMode.LIVE:
                    assert result_state == ExecutionState.BLOCKED or not ok

                raw_ref = f"{assessment_id}:{step.step_id}"
                with self._lock:
                    s["raw_outputs"][raw_ref] = raw
                    s["audit"].append(
                        self._audit(
                            s["request_id"],
                            assessment_id,
                            "step_finished",
                            result_state,
                            step_id=step.step_id,
                            tool_id=definition.tool_id,
                            ok=ok,
                        )
                    )

                finding_type = "mock" if is_mock else ("blocked" if result_state == ExecutionState.BLOCKED else ("enrichment" if definition.domain.value == "threat_intelligence" else "info"))
                if result_state == ExecutionState.FAILED:
                    finding_type = "error"

                findings.append(
                    NormalizedResult(
                        assessment_id=assessment_id,
                        request_id=s["request_id"],
                        tool_id=definition.tool_id,
                        domain=definition.domain,
                        target_reference=str(
                            step.validated_arguments.get("target")
                            or step.validated_arguments.get("target_url")
                            or step.validated_arguments.get("account_ref")
                            or None
                        ),
                        observation=observation,
                        finding_type=finding_type,  # type: ignore[arg-type]
                        severity="none" if is_mock or result_state == ExecutionState.BLOCKED else "info",
                        confidence=0.0 if is_mock or result_state == ExecutionState.BLOCKED else 0.5,
                        evidence=[
                            {
                                "type": "tool_raw_ref",
                                "ref": raw_ref,
                                "provenance_requirements": definition.provenance_requirements,
                            }
                        ],
                        source=definition.adapter_id or "adapter",
                        execution_status=result_state,
                        limitations=limitations,
                        raw_output_ref=raw_ref,
                        is_mock=is_mock,
                        is_rag_derived=definition.tool_id.startswith("rag_"),
                        is_llm_interpretation=False,
                        human_reviewed=False,
                    )
                )
                completed_steps.add(step.step_id)

            pending = still if progress else []
            if not progress and pending:
                # unmet dependencies — fail remaining
                from research.agent.foundation.schemas import Domain as _Domain

                for step in pending:
                    findings.append(
                        NormalizedResult(
                            assessment_id=assessment_id,
                            request_id=s["request_id"],
                            tool_id=step.selected_tool,
                            domain=plan.domain or _Domain.PLATFORM,
                            observation="Dependency unmet — step skipped",
                            finding_type="error",
                            source="orchestrator",
                            execution_status=ExecutionState.FAILED,
                            limitations=[f"unmet_dependencies:{step.dependencies}"],
                        )
                    )
                    completed_steps.add(step.step_id)
                break

        with self._lock:
            s["results"] = findings
            s["state"] = ExecutionState.COMPLETED
            s["audit"].append(self._audit(s["request_id"], assessment_id, "assessment_completed", ExecutionState.COMPLETED))
            s["report"] = build_structured_report(s, findings=findings)
        return self.get_status(assessment_id)


# Process-local singleton for API
_ORCH: AssessmentOrchestrator | None = None


def get_orchestrator() -> AssessmentOrchestrator:
    global _ORCH
    if _ORCH is None:
        _ORCH = AssessmentOrchestrator()
    return _ORCH
