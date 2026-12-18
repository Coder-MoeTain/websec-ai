"""Milestone A — LIVE execution via UnifiedToolRegistry ToolExecutionService.

Exact lab scope, timeout, pre-flight cancellation, CAS artifact capture.
Phase 8.16: persist registry_args, strict ports (no str coercion), cancel fidelity.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable
from uuid import uuid4

from research.authorization_v1.schema import AgentAuthorization
from research.autonomous_execution_v1.events import utc_now
from research.autonomous_execution_v1.policy import LAB_TARGET
from research.autonomous_execution_v1.session import ExecutionRecord
from research.autonomous_execution_v1.validate import validate_autonomous_proposal
from research.tool_registry_v1.capture import ToolExecutionService
from research.tool_registry_v1.schemas import ExecutionClassification, ToolKind


def to_registry_arguments(tool_id: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Map autonomous allowlist args → registry adapter argv schema.

    Returns (registry_args, mapping_reason). Never silently coerces int ports.
    """
    args = dict(arguments or {})
    if tool_id == "echo_probe":
        op = args.get("operation")
        msg = args.get("message")
        if op is not None and not isinstance(op, str):
            raise PermissionError(f"live_type_error:operation:{type(op).__name__}")
        if msg is not None and not isinstance(msg, str):
            raise PermissionError(f"live_type_error:message:{type(msg).__name__}")
        return (
            {
                "operation": op or "echo",
                "message": msg or "websec-milestone-a-echo",
            },
            "echo_passthrough_with_defaults",
        )
    if tool_id == "nmap_scan":
        # Strict: only accept already-validated str ports / host from proposal path
        host = args.get("host", "127.0.0.1")
        ports = args.get("ports", "3000")
        if not isinstance(host, str):
            raise PermissionError(f"live_type_error:host:{type(host).__name__}")
        if isinstance(ports, list):
            if not ports or any(not isinstance(p, str) for p in ports):
                raise PermissionError("live_type_error:ports:expected_list_str")
            if any(p != "3000" for p in ports):
                raise PermissionError(f"live_scope_ports:{ports}")
            ports_s = "3000"
        elif isinstance(ports, str):
            ports_s = ports
        else:
            raise PermissionError(f"live_type_error:ports:{type(ports).__name__}")
        if host != "127.0.0.1":
            raise PermissionError(f"live_scope_host:{host}")
        if ports_s != "3000":
            raise PermissionError(f"live_scope_ports:{ports_s}")
        op = args.get("operation") or "port_scan"
        if not isinstance(op, str):
            raise PermissionError(f"live_type_error:operation:{type(op).__name__}")
        if op in {"version", "detect", "which"}:
            return (
                {"operation": op, "target": "127.0.0.1", "ports": "3000"},
                "nmap_version_family_lab_clamped",
            )
        return (
            {"operation": "port_scan", "target": "127.0.0.1", "ports": "3000"},
            "nmap_port_scan_lab_clamped",
        )
    if tool_id == "zap_passive_or_active":
        # Default: version-only. Phase 9.3 controlled pilot may lift to passive AF only.
        from research.autonomous_assessment_v1.live_gate import (
            live_scan_env_open,
            milestone_a_live_enabled,
        )

        mode = str(args.get("mode") or "").strip().lower()
        target_url = str(args.get("target_url") or "").rstrip("/")
        if (
            milestone_a_live_enabled()
            and live_scan_env_open()
            and mode == "passive"
            and target_url == LAB_TARGET.rstrip("/")
        ):
            # Trusted plan path only — never accept arbitrary model/operator argv for -autorun
            import os
            from pathlib import Path

            plan = Path(
                os.environ.get("WEBSEC_ZAP_AF_PLAN")
                or (
                    Path(__file__).resolve().parents[2]
                    / "datasets"
                    / "reports"
                    / "phase8"
                    / "task_9_3_live_pilot"
                    / "zap_af_passive_pilot.yaml"
                )
            )
            if not plan.is_file():
                raise PermissionError(f"zap_af_plan_missing:{plan}")
            return (
                {
                    "operation": "passive_scan",
                    "target_url": LAB_TARGET,
                    "autorun_plan": str(plan.resolve()),
                },
                "zap_passive_af_phase93_pilot",
            )
        return (
            {"operation": "version", "target_url": LAB_TARGET},
            "zap_milestone_a_version_only_safety_clamp",
        )
    if tool_id == "nuclei_scan":
        from research.autonomous_assessment_v1.live_gate import (
            live_scan_env_open,
            milestone_a_live_enabled,
        )

        target = str(args.get("target") or args.get("target_url") or "").rstrip("/")
        templates = args.get("templates") or []
        safe_prefixes = ("http/misconfiguration/", "http/misconfiguration")
        templates_ok = isinstance(templates, list) and templates and all(
            isinstance(t, str) and t.replace("\\", "/").startswith(safe_prefixes)
            for t in templates
        )
        banned = ("dos", "fuzz", "intrusive", "exploit", "rce", "lfi", "sqli", "takeover", "brute")
        joined = " ".join(str(t).lower() for t in (templates or []))
        if any(b in joined for b in banned):
            raise PermissionError("nuclei_intrusive_templates_forbidden")
        if (
            milestone_a_live_enabled()
            and live_scan_env_open()
            and target == LAB_TARGET.rstrip("/")
            and templates_ok
        ):
            from pathlib import Path

            templates_dir = Path.home() / "nuclei-templates" / "http" / "misconfiguration"
            if not templates_dir.is_dir():
                raise PermissionError(f"nuclei_templates_missing:{templates_dir}")
            return (
                {
                    "operation": "template_scan",
                    "target_url": LAB_TARGET,
                    "templates_dir": str(templates_dir),
                },
                "nuclei_safe_misconfig_phase93_pilot",
            )
        return (
            {"operation": "version", "target_url": LAB_TARGET},
            "nuclei_milestone_a_version_only_safety_clamp",
        )
    if tool_id == "nikto_scan":
        return (
            {"operation": "version", "target": LAB_TARGET},
            "nikto_milestone_a_version_only_safety_clamp",
        )
    return args, "passthrough_unmapped_tool"


def assert_exact_lab_scope(tool_id: str, registry_args: dict[str, Any]) -> None:
    """Fail closed if LIVE args escape 127.0.0.1:3000 / lab URL. No int→str coercion."""
    if tool_id == "echo_probe":
        return
    if tool_id == "nmap_scan":
        host = registry_args.get("target") or registry_args.get("host")
        ports = registry_args.get("ports")
        if not isinstance(host, str) or host != "127.0.0.1":
            raise PermissionError(f"live_scope_host:{host!r}")
        if not isinstance(ports, str) or ports != "3000":
            raise PermissionError(f"live_scope_ports:{ports!r}")
        return
    target = registry_args.get("target") or registry_args.get("target_url") or registry_args.get("host")
    if target is None:
        return
    if not isinstance(target, str):
        raise PermissionError(f"live_type_error:target:{type(target).__name__}")
    if target.rstrip("/") not in {LAB_TARGET.rstrip("/"), "127.0.0.1"}:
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
            registry_arguments=None,
            mapping_reason="cancelled_before_map",
        )

    # Pre-map: proposal args must already pass strict autonomous validation
    pre = validate_autonomous_proposal(tool_id=tool_id, arguments=arguments)
    if not pre["ok"]:
        return ExecutionRecord(
            execution_id=f"aex_block_{uuid4().hex[:10]}",
            tool_id=tool_id,
            arguments=dict(arguments),
            fingerprint=fingerprint,
            mode="LIVE",
            status="BLOCKED",
            started_at=utc_now(),
            finished_at=utc_now(),
            exit_code=None,
            stdout="",
            stderr=f"[BLOCKED] proposal_validation:{','.join(pre['reasons'])}",
            scanners_executed=False,
            is_simulation=False,
            authorization_id=authorization.authorization_id,
            proposal=proposal,
            rationale=rationale,
            error="proposal_validation_failed_before_live",
            registry_arguments={},
            mapping_reason="blocked_pre_validation",
        )

    try:
        registry_args, mapping_reason = to_registry_arguments(tool_id, pre["normalized_arguments"])
        assert_exact_lab_scope(tool_id, registry_args)
    except PermissionError as exc:
        return ExecutionRecord(
            execution_id=f"aex_block_{uuid4().hex[:10]}",
            tool_id=tool_id,
            arguments=dict(arguments),
            fingerprint=fingerprint,
            mode="LIVE",
            status="BLOCKED",
            started_at=utc_now(),
            finished_at=utc_now(),
            stderr=f"[BLOCKED] {exc}",
            scanners_executed=False,
            is_simulation=False,
            authorization_id=authorization.authorization_id,
            proposal=proposal,
            rationale=rationale,
            error=str(exc),
            registry_arguments={},
            mapping_reason="blocked_scope_or_type",
        )

    # Phase 8.16: re-authorize the *mapped* argv (auth ≠ proposal argv fidelity)
    from research.authorization_v1.boundary import enforce_authorization

    post_auth = enforce_authorization(
        auth=authorization,
        tool_id=tool_id,
        arguments=registry_args,
        session_id=authorization.session_id,
    )
    if not post_auth.allowed:
        return ExecutionRecord(
            execution_id=f"aex_block_{uuid4().hex[:10]}",
            tool_id=tool_id,
            arguments=dict(arguments),
            fingerprint=fingerprint,
            mode="LIVE",
            status="BLOCKED",
            started_at=utc_now(),
            finished_at=utc_now(),
            stderr=f"[BLOCKED] registry_args_auth:{','.join(post_auth.reasons)}",
            scanners_executed=False,
            is_simulation=False,
            authorization_id=authorization.authorization_id,
            proposal=proposal,
            rationale=rationale,
            error="registry_args_authorization_failed",
            registry_arguments=dict(registry_args),
            mapping_reason=f"{mapping_reason}|blocked_post_map_auth",
        )

    lab = authorization.to_lab_authorization()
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

    cancelled_after = bool(cancel_check and cancel_check())

    stdout = (
        (result.stdout or b"").decode("utf-8", errors="replace")
        if isinstance(result.stdout, (bytes, bytearray))
        else str(result.stdout or "")
    )
    stderr = (
        (result.stderr or b"").decode("utf-8", errors="replace")
        if isinstance(result.stderr, (bytes, bytearray))
        else str(result.stderr or "")
    )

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

    if cancelled_after:
        status = "CANCELLED_AFTER_COMPLETION" if result.ok else "CANCELLED"
        error = "cancelled_by_operator_after_start"
        if stderr:
            stderr = f"{stderr}\n[CANCELLED] cancel_requested after subprocess"
        else:
            stderr = "[CANCELLED] cancel_requested after subprocess"
    elif result.timed_out:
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
        scanners_executed=scanners_executed and not cancelled_after,
        is_simulation=False,
        authorization_id=authorization.authorization_id,
        proposal=proposal,
        rationale=rationale,
        error=error,
        registry_arguments=dict(registry_args),
        mapping_reason=mapping_reason,
    )
