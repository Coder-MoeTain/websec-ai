"""Milestone A — LIVE execution via UnifiedToolRegistry ToolExecutionService.

Exact lab scope, timeout, pre-flight cancellation, CAS artifact capture.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable
from uuid import uuid4

from research.authorization_v1.schema import AgentAuthorization
from research.autonomous_execution_v1.events import utc_now
from research.autonomous_execution_v1.policy import LAB_TARGET
from research.autonomous_execution_v1.session import ExecutionRecord
from research.tool_registry_v1.capture import ToolExecutionService
from research.tool_registry_v1.schemas import ExecutionClassification, ToolKind


def to_registry_arguments(tool_id: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Map autonomous allowlist args → registry adapter argv schema."""
    args = dict(arguments or {})
    if tool_id == "echo_probe":
        return {
            "operation": str(args.get("operation") or "echo"),
            "message": str(args.get("message") or "websec-milestone-a-echo"),
        }
    if tool_id == "nmap_scan":
        op = str(args.get("operation") or "port_scan")
        # Autonomous "version" stays non-contact; port scan uses exact lab port
        if op in {"version", "detect", "which"}:
            return {"operation": op, "target": "127.0.0.1", "ports": "3000"}
        return {
            "operation": "port_scan",
            "target": "127.0.0.1",
            "ports": "3000",
        }
    if tool_id == "zap_passive_or_active":
        return {
            "operation": "version",  # safe default without autorun plan
            "target_url": LAB_TARGET,
        }
    if tool_id == "nuclei_scan":
        return {
            "operation": "version",
            "target_url": LAB_TARGET,
        }
    if tool_id == "nikto_scan":
        return {
            "operation": "version",
            "target": LAB_TARGET,
        }
    return args


def assert_exact_lab_scope(tool_id: str, registry_args: dict[str, Any]) -> None:
    """Fail closed if LIVE args escape 127.0.0.1:3000 / lab URL."""
    if tool_id == "echo_probe":
        return
    target = str(
        registry_args.get("target")
        or registry_args.get("target_url")
        or registry_args.get("host")
        or ""
    ).strip()
    if tool_id == "nmap_scan":
        host = str(registry_args.get("target") or registry_args.get("host") or "").strip()
        ports = str(registry_args.get("ports") or "").strip()
        if host not in {"127.0.0.1"}:
            raise PermissionError(f"live_scope_host:{host}")
        op = str(registry_args.get("operation") or "")
        if op in {"port_scan", "service_detect"} and ports != "3000":
            raise PermissionError(f"live_scope_ports:{ports}")
        return
    if target and target.rstrip("/") not in {LAB_TARGET.rstrip("/"), "127.0.0.1"}:
        raise PermissionError(f"live_scope_target:{target}")


def execute_live_tool(
    *,
    tool_id: str,
    arguments: dict[str, Any],
    fingerprint: str,
    authorization: AgentAuthorization,
    assessment_id: str,
    proposal: dict[str, Any] | None,
    rationale: str | None,
    obs_root: Path | str | None,
    timeout_seconds: float,
    cancel_check: Callable[[], bool] | None = None,
) -> ExecutionRecord:
    """Run one allowlisted tool through ToolExecutionService. Records blocked/failed honestly."""
    if cancel_check and cancel_check():
        return ExecutionRecord(
            execution_id=f"aex_cancel_{uuid4().hex[:10]}",
            tool_id=tool_id,
            arguments=dict(arguments),
            fingerprint=fingerprint,
            mode="LIVE",
            status="CANCELLED",
            started_at=utc_now(),
            finished_at=utc_now(),
            exit_code=None,
            stdout="",
            stderr="[CANCELLED] before subprocess start",
            scanners_executed=False,
            is_simulation=False,
            authorization_id=authorization.authorization_id,
            proposal=proposal,
            rationale=rationale,
            error="cancelled_by_operator",
        )

    registry_args = to_registry_arguments(tool_id, arguments)
    assert_exact_lab_scope(tool_id, registry_args)

    # Bound timeout via LabAuthorization projection
    lab = authorization.to_lab_authorization()
    # Clamp max_timeout on a copy-like override via model_copy if available
    try:
        lab = lab.model_copy(
            update={"max_timeout_seconds": min(float(lab.max_timeout_seconds), float(timeout_seconds))}
        )
    except Exception:  # noqa: BLE001
        pass

    root = Path(obs_root) if obs_root else None
    svc = ToolExecutionService(obs_root=root)
    started = utc_now()
    result = svc.execute(
        tool_id,
        registry_args,
        assessment_id=assessment_id,
        authorization=lab,
        capture=True,
    )
    finished = utc_now()

    if cancel_check and cancel_check():
        # Subprocess may have finished; mark cancellation requested after the fact
        pass

    stdout = (result.stdout or b"").decode("utf-8", errors="replace") if isinstance(result.stdout, (bytes, bytearray)) else str(result.stdout or "")
    stderr = (result.stderr or b"").decode("utf-8", errors="replace") if isinstance(result.stderr, (bytes, bytearray)) else str(result.stderr or "")

    is_real_tool = result.tool_kind == ToolKind.REAL_TOOL
    scanners_executed = bool(
        is_real_tool
        and result.classification
        not in {
            ExecutionClassification.BLOCKED,
            ExecutionClassification.NOT_INSTALLED,
        }
        and str(registry_args.get("operation") or "")
        not in {"version", "detect", "which"}
    )

    if result.timed_out:
        status = "TIMEOUT"
        error = "tool_timeout"
    elif result.classification == ExecutionClassification.BLOCKED:
        status = "BLOCKED"
        error = ",".join(result.errors) or "blocked"
    elif result.classification == ExecutionClassification.NOT_INSTALLED:
        status = "TOOL_NOT_INSTALLED"
        error = "TOOL_NOT_INSTALLED"
    elif not result.ok:
        status = "FAILED"
        error = ",".join(result.errors) or "execution_failed"
    else:
        status = "COMPLETED"
        error = None

    return ExecutionRecord(
        execution_id=result.execution_id or f"aex_live_{uuid4().hex[:10]}",
        tool_id=tool_id,
        arguments=dict(arguments),
        fingerprint=fingerprint,
        mode="LIVE",
        status=status,
        started_at=result.started_at or started,
        finished_at=result.completed_at or finished,
        exit_code=result.exit_code,
        stdout=stdout[:2_000_000],
        stderr=stderr[:500_000],
        tool_version=result.version,
        observation_id=result.observation_id,
        artifact_sha256=result.artifact_sha256,
        scanners_executed=scanners_executed,
        is_simulation=False,
        authorization_id=authorization.authorization_id,
        proposal=proposal,
        rationale=rationale,
        error=error,
    )
