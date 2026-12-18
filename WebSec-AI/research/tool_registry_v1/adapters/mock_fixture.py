"""Explicit MOCK_TOOL — never used as silent fallback for REAL_TOOL."""

from __future__ import annotations

from typing import Any

from research.tool_registry_v1.adapters.base import ToolAdapter
from research.tool_registry_v1.schemas import (
    ExecutionClassification,
    LabAuthorization,
    ToolExecutionResult,
    ToolKind,
    ToolSpec,
    utc_now,
)


class MockFixtureAdapter(ToolAdapter):
    adapter_id = "adapter_mock_fixture"

    def execute(
        self,
        spec: ToolSpec,
        arguments: dict[str, Any],
        *,
        authorization: LabAuthorization | None,
    ) -> ToolExecutionResult:
        if spec.tool_kind != ToolKind.MOCK_TOOL:
            return ToolExecutionResult(
                tool_id=spec.tool_id,
                tool_kind=spec.tool_kind,
                classification=ExecutionClassification.BLOCKED,
                ok=False,
                errors=["mock_adapter_only_for_MOCK_TOOL"],
                is_mock=True,
            )
        msg = str(arguments.get("message") or "explicit mock fixture")
        now = utc_now()
        body = f'{{"mock": true, "message": "{msg}"}}'.encode("utf-8")
        return ToolExecutionResult(
            tool_id=spec.tool_id,
            tool_kind=ToolKind.MOCK_TOOL,
            classification=ExecutionClassification.MOCK_FIXTURE,
            ok=True,
            installed=None,
            stdout=body,
            stderr=b"",
            exit_code=0,
            started_at=now,
            completed_at=now,
            normalized={"mock": True, "message": msg, "classification": "MOCK_FIXTURE"},
            limitations=["Explicit MOCK_FIXTURE — not a real scanner experiment."],
            is_mock=True,
            approval_ref=authorization.approval_ref if authorization else None,
        )
