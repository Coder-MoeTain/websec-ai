"""Common adapter interface — LLM never executes shell; adapters fail closed for live active."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from research.agent.foundation.schemas import ExecutionMode, ExecutionState, ToolDefinition


@dataclass
class AdapterResult:
    ok: bool
    state: ExecutionState
    raw_output: dict[str, Any] = field(default_factory=dict)
    observation: str = ""
    contacted_external_target: bool = False
    is_mock: bool = False
    error: str | None = None
    duration_ms: float = 0.0
    limitations: list[str] = field(default_factory=list)


class ToolAdapter(ABC):
    adapter_id: str = "base"

    @abstractmethod
    def execute(
        self,
        definition: ToolDefinition,
        arguments: dict[str, Any],
        *,
        mode: ExecutionMode,
        cancel_flag: Any | None = None,
    ) -> AdapterResult:
        raise NotImplementedError

    def _blocked_live(self, definition: ToolDefinition, reason: str) -> AdapterResult:
        return AdapterResult(
            ok=False,
            state=ExecutionState.BLOCKED,
            observation=reason,
            contacted_external_target=False,
            is_mock=False,
            error="active_execution_blocked",
            limitations=[
                "Task 6.6 authorization architecture remains deferred.",
                "Live active scanning / exploitation is not authorized in Task 6.26.",
                f"tool_id={definition.tool_id} availability={definition.availability_status.value}",
            ],
        )


class MockDryRunAdapter(ToolAdapter):
    """Generic dry-run mock — never contacts targets, never shells out."""

    def __init__(self, adapter_id: str, tool_label: str):
        self.adapter_id = adapter_id
        self.tool_label = tool_label

    def execute(
        self,
        definition: ToolDefinition,
        arguments: dict[str, Any],
        *,
        mode: ExecutionMode,
        cancel_flag: Any | None = None,
    ) -> AdapterResult:
        t0 = time.perf_counter()
        if cancel_flag is not None and getattr(cancel_flag, "is_set", lambda: False)():
            return AdapterResult(
                ok=False,
                state=ExecutionState.CANCELLED,
                observation="cancelled before dry-run",
                duration_ms=(time.perf_counter() - t0) * 1000,
            )
        if mode == ExecutionMode.LIVE or (definition.active_scan and mode not in {ExecutionMode.DRY_RUN, ExecutionMode.MOCK}):
            return self._blocked_live(
                definition,
                f"{self.tool_label} live execution blocked (fail-closed).",
            )
        # Even if caller asks LIVE on active tool — block
        if definition.active_scan and mode == ExecutionMode.LIVE:
            return self._blocked_live(definition, f"{self.tool_label} LIVE blocked.")

        op = arguments.get("operation") or (definition.supported_operations[0] if definition.supported_operations else "dry_run")
        target = arguments.get("target") or arguments.get("target_url") or arguments.get("account_ref") or "n/a"
        raw = {
            "mock": True,
            "tool_id": definition.tool_id,
            "operation": op,
            "target_reference": target,
            "message": f"Dry-run mock for {self.tool_label}; no packets sent; no process spawned.",
            "would_run": False,
        }
        return AdapterResult(
            ok=True,
            state=ExecutionState.DRY_RUN,
            raw_output=raw,
            observation=f"[MOCK/DRY_RUN] {self.tool_label} operation={op} target={target} — no external contact.",
            contacted_external_target=False,
            is_mock=True,
            duration_ms=(time.perf_counter() - t0) * 1000,
            limitations=["Mock result only — not a real assessment finding."],
        )


class RagThreatIntelAdapter(ToolAdapter):
    adapter_id = "adapter_rag_ti"

    def execute(
        self,
        definition: ToolDefinition,
        arguments: dict[str, Any],
        *,
        mode: ExecutionMode,
        cancel_flag: Any | None = None,
    ) -> AdapterResult:
        t0 = time.perf_counter()
        if cancel_flag is not None and getattr(cancel_flag, "is_set", lambda: False)():
            return AdapterResult(ok=False, state=ExecutionState.CANCELLED, observation="cancelled")
        try:
            if definition.tool_id == "rag_retrieve":
                from research.agent.tools import tool_rag_retrieve

                tc = tool_rag_retrieve(
                    str(arguments.get("query") or ""),
                    top_k=int(arguments.get("top_k") or 5),
                    sources=arguments.get("sources"),
                )
                raw = tc.response_redacted
                return AdapterResult(
                    ok=tc.outcome == "success",
                    state=ExecutionState.COMPLETED if tc.outcome == "success" else ExecutionState.FAILED,
                    raw_output=raw,
                    observation=f"RAG retrieve returned {raw.get('n_hits', 0)} hits.",
                    contacted_external_target=False,
                    is_mock=False,
                    duration_ms=tc.duration_ms or (time.perf_counter() - t0) * 1000,
                    limitations=["Read-only KB retrieval; not an active scan."],
                )
            if definition.tool_id == "rag_query":
                from research.agent.tools import tool_rag_query

                tc = tool_rag_query(
                    str(arguments.get("query") or ""),
                    generate=bool(arguments.get("generate", False)),
                )
                raw = tc.response_redacted
                return AdapterResult(
                    ok=tc.outcome == "success",
                    state=ExecutionState.COMPLETED if tc.outcome == "success" else ExecutionState.FAILED,
                    raw_output=raw,
                    observation="RAG query completed (verification gated).",
                    contacted_external_target=False,
                    is_mock=False,
                    duration_ms=tc.duration_ms or (time.perf_counter() - t0) * 1000,
                    limitations=["Evidence-grounded; generate default false in foundation dry paths."],
                )
            return AdapterResult(
                ok=False,
                state=ExecutionState.FAILED,
                error="unsupported_tool_for_adapter",
                observation=f"Adapter {self.adapter_id} does not handle {definition.tool_id}",
            )
        except Exception as exc:  # noqa: BLE001
            return AdapterResult(
                ok=False,
                state=ExecutionState.FAILED,
                error=f"{type(exc).__name__}: {exc}",
                observation="RAG adapter failure",
                duration_ms=(time.perf_counter() - t0) * 1000,
            )


class PassivePlatformAdapter(ToolAdapter):
    """Maps existing passive platform tools — no shell, no active scan."""

    adapter_id = "adapter_passive_platform"

    def execute(
        self,
        definition: ToolDefinition,
        arguments: dict[str, Any],
        *,
        mode: ExecutionMode,
        cancel_flag: Any | None = None,
    ) -> AdapterResult:
        t0 = time.perf_counter()
        if cancel_flag is not None and getattr(cancel_flag, "is_set", lambda: False)():
            return AdapterResult(ok=False, state=ExecutionState.CANCELLED, observation="cancelled")
        try:
            from research.agent import tools as T

            mapping = {
                "platform_status": lambda: T.tool_platform_status(),
                "dataset_summary": lambda: T.tool_dataset_summary(),
                "evaluate_threshold": lambda: T.tool_evaluate_threshold(),
                "research_dataset_audit": lambda: T.tool_research_dataset_audit(run=bool(arguments.get("run", False))),
                "code_detect": lambda: T.tool_code_detect(
                    str(arguments.get("source_code") or ""),
                    device=str(arguments.get("device") or "cpu"),
                ),
                "passive_job_status": lambda: T.tool_passive_job_status(str(arguments.get("job_id") or "")),
                "passive_assessment_upload": lambda: T.tool_passive_assessment_upload(
                    arguments.get("evidence"),
                    kind=str(arguments.get("kind") or "assessment"),
                    actor=str(arguments.get("actor") or "agent:foundation"),
                ),
            }
            fn = mapping.get(definition.tool_id)
            if not fn:
                return AdapterResult(
                    ok=False,
                    state=ExecutionState.FAILED,
                    error="unsupported_tool_for_adapter",
                    observation=f"No passive mapping for {definition.tool_id}",
                )
            tc = fn()
            return AdapterResult(
                ok=tc.outcome == "success",
                state=ExecutionState.COMPLETED if tc.outcome == "success" else ExecutionState.FAILED,
                raw_output=tc.response_redacted,
                observation=f"Passive tool {definition.tool_id} outcome={tc.outcome}",
                contacted_external_target=False,
                is_mock=bool(tc.simulated_tool_output),
                error=tc.error,
                duration_ms=tc.duration_ms or (time.perf_counter() - t0) * 1000,
                limitations=["Passive/read-only path; not active pentest evidence."],
            )
        except Exception as exc:  # noqa: BLE001
            return AdapterResult(
                ok=False,
                state=ExecutionState.FAILED,
                error=f"{type(exc).__name__}: {exc}",
                observation="passive adapter failure",
                duration_ms=(time.perf_counter() - t0) * 1000,
            )


_ADAPTERS: dict[str, ToolAdapter] = {
    "adapter_rag_ti": RagThreatIntelAdapter(),
    "adapter_passive_platform": PassivePlatformAdapter(),
    "adapter_nmap": MockDryRunAdapter("adapter_nmap", "Nmap"),
    "adapter_zap": MockDryRunAdapter("adapter_zap", "OWASP ZAP"),
    "adapter_nikto": MockDryRunAdapter("adapter_nikto", "Nikto"),
    "adapter_nuclei": MockDryRunAdapter("adapter_nuclei", "Nuclei"),
    "adapter_lynis": MockDryRunAdapter("adapter_lynis", "Lynis"),
    "adapter_prowler": MockDryRunAdapter("adapter_prowler", "Prowler"),
}


def get_adapter(adapter_id: str | None) -> ToolAdapter | None:
    if not adapter_id:
        return None
    return _ADAPTERS.get(adapter_id)
