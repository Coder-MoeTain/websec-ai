"""Adapter interface — never silently substitute mock for REAL_TOOL."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from research.tool_registry_v1.schemas import (
    ExecutionClassification,
    LabAuthorization,
    ToolExecutionResult,
    ToolKind,
    ToolSpec,
    utc_now,
)


class ToolAdapter(ABC):
    adapter_id: str = "base"

    @abstractmethod
    def execute(
        self,
        spec: ToolSpec,
        arguments: dict[str, Any],
        *,
        authorization: LabAuthorization | None,
    ) -> ToolExecutionResult:
        raise NotImplementedError


def blocked_result(
    spec: ToolSpec,
    *,
    reason: str,
    classification: ExecutionClassification = ExecutionClassification.BLOCKED,
    installed: bool | None = None,
    version: str | None = None,
    path: str | None = None,
    approval_ref: str | None = None,
    target: str | None = None,
) -> ToolExecutionResult:
    return ToolExecutionResult(
        tool_id=spec.tool_id,
        tool_kind=spec.tool_kind,
        classification=classification,
        ok=False,
        installed=installed,
        version=version,
        executable_path=path,
        target_reference=target,
        approval_ref=approval_ref,
        errors=[reason],
        limitations=["fail_closed_execution_boundary"],
        is_mock=False,
        started_at=utc_now(),
        completed_at=utc_now(),
        normalized={"status": classification.value, "reason": reason},
    )


def not_installed(spec: ToolSpec) -> ToolExecutionResult:
    return blocked_result(
        spec,
        reason="NOT_INSTALLED",
        classification=ExecutionClassification.NOT_INSTALLED,
        installed=False,
    )
