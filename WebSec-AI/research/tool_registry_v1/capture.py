"""Execute registered tools and dual-write full raw output into Observation Layer v1."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from research.observation_layer_v1.dual_write import DualWriteCoordinator
from research.observation_layer_v1.schemas import DualWriteRequest, ExecutionStatus, Provenance
from research.tool_registry_v1.adapters import build_adapter_map, get_adapter
from research.tool_registry_v1.registry import UnifiedToolRegistry
from research.tool_registry_v1.schemas import (
    ExecutionClassification,
    LabAuthorization,
    ToolExecutionResult,
    ToolKind,
    new_id,
)


class SchemaValidationError(ValueError):
    pass


def validate_arguments(input_schema: dict[str, Any], arguments: dict[str, Any]) -> None:
    if not input_schema:
        return
    required = input_schema.get("required") or []
    props = input_schema.get("properties") or {}
    for key in required:
        if key not in arguments:
            raise SchemaValidationError(f"missing_required:{key}")
    if input_schema.get("additionalProperties") is False:
        for key in arguments:
            if key not in props:
                raise SchemaValidationError(f"unexpected_property:{key}")
    for key, value in arguments.items():
        sch = props.get(key)
        if not sch:
            continue
        enum = sch.get("enum")
        if enum is not None and value not in enum:
            raise SchemaValidationError(f"enum_mismatch:{key}")
        t = sch.get("type")
        if t == "string" and not isinstance(value, str):
            raise SchemaValidationError(f"type_mismatch:{key}:string")
        if t == "integer" and not isinstance(value, int):
            raise SchemaValidationError(f"type_mismatch:{key}:integer")
        if t == "number" and not isinstance(value, (int, float)):
            raise SchemaValidationError(f"type_mismatch:{key}:number")
        if t == "array" and not isinstance(value, list):
            raise SchemaValidationError(f"type_mismatch:{key}:array")


def _map_exec_status(result: ToolExecutionResult) -> ExecutionStatus:
    if result.classification == ExecutionClassification.BLOCKED:
        return ExecutionStatus.BLOCKED
    if result.classification == ExecutionClassification.NOT_INSTALLED:
        return ExecutionStatus.BLOCKED
    if result.classification == ExecutionClassification.FAILED:
        return ExecutionStatus.FAILED
    if result.classification == ExecutionClassification.MOCK_FIXTURE:
        return ExecutionStatus.DRY_RUN
    if result.ok:
        return ExecutionStatus.COMPLETED
    return ExecutionStatus.FAILED


def _pack_raw(result: ToolExecutionResult) -> tuple[bytes, str]:
    """Preserve full stdout/stderr in a stable JSON envelope (no volatile timestamps).

    Timestamps/duration live in normalized_data / observation fields so identical
    executions remain idempotent under DualWriteCoordinator.
    """
    import base64

    envelope = {
        "schema": "tool_registry_raw_v1",
        "tool_id": result.tool_id,
        "tool_kind": result.tool_kind.value,
        "classification": result.classification.value,
        "executable_path": result.executable_path,
        "version": result.version,
        "argv": result.argv,
        "exit_code": result.exit_code,
        "timed_out": result.timed_out,
        "approval_ref": result.approval_ref,
        "target_reference": result.target_reference,
        "stdout_b64": base64.b64encode(result.stdout or b"").decode("ascii"),
        "stderr_b64": base64.b64encode(result.stderr or b"").decode("ascii"),
        "stdout_utf8": (result.stdout or b"").decode("utf-8", errors="replace"),
        "stderr_utf8": (result.stderr or b"").decode("utf-8", errors="replace"),
        "errors": result.errors,
        "limitations": result.limitations,
        "is_mock": result.is_mock,
    }
    raw = json.dumps(envelope, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
    return raw, "application/json"


class ToolExecutionService:
    """Research-only tool execution + Observation Layer dual-write."""

    def __init__(
        self,
        *,
        registry: UnifiedToolRegistry | None = None,
        obs_root: Path | None = None,
        coordinator: DualWriteCoordinator | None = None,
    ):
        self.registry = registry or UnifiedToolRegistry()
        self.adapters = build_adapter_map()
        self.coordinator = coordinator or DualWriteCoordinator(obs_root)

    def execute(
        self,
        tool_id: str,
        arguments: dict[str, Any] | None = None,
        *,
        assessment_id: str,
        authorization: LabAuthorization | None = None,
        capture: bool = True,
        execution_id: str | None = None,
    ) -> ToolExecutionResult:
        spec = self.registry.require(tool_id)
        args = dict(arguments or {})
        try:
            validate_arguments(spec.input_schema, args)
        except SchemaValidationError as exc:
            return ToolExecutionResult(
                tool_id=tool_id,
                tool_kind=spec.tool_kind,
                classification=ExecutionClassification.FAILED,
                ok=False,
                errors=[str(exc)],
                is_mock=spec.tool_kind == ToolKind.MOCK_TOOL,
                normalized={"schema_error": str(exc)},
            )

        adapter = get_adapter(spec.adapter, self.adapters)
        if adapter is None:
            return ToolExecutionResult(
                tool_id=tool_id,
                tool_kind=spec.tool_kind,
                classification=ExecutionClassification.FAILED,
                ok=False,
                errors=[f"adapter_missing:{spec.adapter}"],
            )

        # Never allow REAL_TOOL to be served by mock adapter
        if spec.tool_kind == ToolKind.REAL_TOOL and adapter.adapter_id == "adapter_mock_fixture":
            return ToolExecutionResult(
                tool_id=tool_id,
                tool_kind=spec.tool_kind,
                classification=ExecutionClassification.BLOCKED,
                ok=False,
                errors=["refuse_silent_mock_fallback"],
                is_mock=False,
            )

        result = adapter.execute(spec, args, authorization=authorization)
        result.execution_id = execution_id or new_id("exec")

        if not capture:
            return result

        raw, media = _pack_raw(result)
        req_hash = hashlib.sha256(
            json.dumps({"tool_id": tool_id, "arguments": args}, sort_keys=True, default=str).encode()
        ).hexdigest()
        receipt = self.coordinator.dual_write(
            DualWriteRequest(
                assessment_id=assessment_id,
                execution_id=result.execution_id,
                tool_id=tool_id,
                tool_version=result.version or f"{tool_id}@registry_v1",
                observation_type=spec.observation_type,  # type: ignore[arg-type]
                target_reference=result.target_reference,
                normalized_data={
                    **(result.normalized or {}),
                    "classification": result.classification.value,
                    "tool_kind": result.tool_kind.value,
                    "approval_ref": result.approval_ref,
                    "started_at": result.started_at,
                    "completed_at": result.completed_at,
                    "duration_ms": result.duration_ms,
                },
                raw_bytes=raw,
                media_type=media,
                execution_status=_map_exec_status(result),
                provenance=Provenance(
                    producer="tool_registry_v1",
                    sources=[{"adapter": spec.adapter, "executable": result.executable_path}],
                    request_hash=req_hash,
                ),
                errors=list(result.errors),
                limitations=list(result.limitations),
                summary=f"{tool_id}:{result.classification.value}",
                is_mock=result.is_mock,
            )
        )
        result.observation_id = receipt.observation_id
        result.artifact_ref = receipt.artifact_ref
        result.artifact_sha256 = receipt.artifact_sha256
        result.receipt_status = receipt.status.value
        return result
