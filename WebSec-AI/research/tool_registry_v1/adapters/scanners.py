"""Real scanner adapters — detect/version allowed; target scans fail-closed without approval."""

from __future__ import annotations

from typing import Any

from research.tool_registry_v1.adapters.base import ToolAdapter, blocked_result, not_installed
from research.tool_registry_v1.authorization import AuthorizationError, check_authorization
from research.tool_registry_v1.detect import detect_install
from research.tool_registry_v1.schemas import (
    ExecutionClassification,
    LabAuthorization,
    ToolExecutionResult,
    ToolSpec,
)
from research.tool_registry_v1.subprocess_runner import run_captured


def _build_scan_argv(spec: ToolSpec, path: str, arguments: dict[str, Any]) -> list[str]:
    op = str(arguments.get("operation") or "")
    target = str(arguments.get("target") or arguments.get("target_url") or "").strip()
    tid = spec.tool_id

    if tid == "nmap_scan":
        if op == "port_scan":
            ports = str(arguments.get("ports") or "80")
            # -Pn -p — still requires auth; never auto-run without flag
            return [path, "-Pn", "-p", ports, "-oX", "-", target]
        if op == "service_detect":
            return [path, "-Pn", "-sV", "-p", str(arguments.get("ports") or "80"), target]
        raise ValueError(f"unsupported_nmap_operation:{op}")

    if tid == "zap_passive_or_active":
        # Passive spider/passive only via Automation Framework plan path in arguments.
        plan = str(arguments.get("autorun_plan") or "").strip()
        if op not in {"passive_scan", "spider"}:
            raise PermissionError("zap_only_passive_or_spider_allowed")
        if not plan:
            raise PermissionError("zap_requires_autorun_plan_path")
        return [
            path,
            "-cmd",
            "-port",
            "18080",
            "-host",
            "127.0.0.1",
            "-autorun",
            plan,
            "-config",
            "network.connection.timeoutInSecs=10",
            "-config",
            "network.localServers.mainProxy.port=18080",
        ]

    if tid == "nuclei_scan":
        # Non-intrusive defaults; caller may pass safer template dir
        templates = str(arguments.get("templates_dir") or "").strip()
        argv = [path, "-u", target, "-jsonl", "-silent", "-severity", "info,low,medium"]
        argv.extend(["-exclude-tags", "dos,fuzz,intrusive,exploit,rce,lfi,sqli"])
        if templates:
            argv.extend(["-t", templates])
        return argv

    if tid == "nikto_scan":
        return [path, "-h", target]

    if tid == "lynis_audit":
        return [path, "audit", "system"]

    if tid == "prowler_scan":
        provider = str(arguments.get("provider") or "aws")
        return [path, provider]

    raise ValueError(f"unsupported_tool:{tid}")


class RealScannerAdapter(ToolAdapter):
    def __init__(self, adapter_id: str):
        self.adapter_id = adapter_id

    def execute(
        self,
        spec: ToolSpec,
        arguments: dict[str, Any],
        *,
        authorization: LabAuthorization | None,
    ) -> ToolExecutionResult:
        if spec.tool_kind.value != "REAL_TOOL":
            return blocked_result(spec, reason="adapter_requires_REAL_TOOL")

        info = detect_install(spec.executable_names, spec.version_args, timeout=min(15.0, spec.timeout))
        op = str(arguments.get("operation") or "detect").lower()

        if op in {"version", "detect", "which"}:
            # Version/detect still requires a minimal auth record (fail closed)
            try:
                check_authorization(
                    spec=spec,
                    arguments={**arguments, "operation": op},
                    authorization=authorization,
                )
            except AuthorizationError as exc:
                return blocked_result(
                    spec,
                    reason=str(exc),
                    installed=info.installed,
                    version=info.version,
                    path=info.path,
                    approval_ref=authorization.approval_ref if authorization else None,
                )
            if not info.installed:
                return not_installed(spec)
            return ToolExecutionResult(
                tool_id=spec.tool_id,
                tool_kind=spec.tool_kind,
                classification=ExecutionClassification.OFFLINE_TEST,
                ok=True,
                installed=True,
                version=info.version,
                executable_path=info.path,
                approval_ref=authorization.approval_ref if authorization else None,
                argv=[info.path or "", *(spec.version_args or [])],
                stdout=(info.version or "").encode("utf-8"),
                stderr=b"",
                exit_code=0,
                normalized={
                    "operation": op,
                    "installed": True,
                    "version": info.version,
                    "path": info.path,
                    "classification": ExecutionClassification.OFFLINE_TEST.value,
                },
                limitations=["Version/detect only — not REAL_LAB_EXECUTION against a target."],
                is_mock=False,
            )

        # Target / active operations
        try:
            check_authorization(spec=spec, arguments=arguments, authorization=authorization)
        except AuthorizationError as exc:
            return blocked_result(
                spec,
                reason=str(exc),
                classification=ExecutionClassification.BLOCKED,
                installed=info.installed,
                version=info.version,
                path=info.path,
                approval_ref=authorization.approval_ref if authorization else None,
                target=str(arguments.get("target") or arguments.get("target_url") or "") or None,
            )

        if not info.installed or not info.path:
            return not_installed(spec)

        # Even with auth, Stage C must set allow_real_scanner_execution — already checked.
        # Extra hard stop: refuse unless env or auth flag (auth flag already required).
        try:
            argv = _build_scan_argv(spec, info.path, arguments)
        except PermissionError as exc:
            return blocked_result(
                spec,
                reason=str(exc),
                installed=True,
                version=info.version,
                path=info.path,
                approval_ref=authorization.approval_ref if authorization else None,
            )
        except ValueError as exc:
            return blocked_result(
                spec,
                reason=str(exc),
                installed=True,
                version=info.version,
                path=info.path,
                approval_ref=authorization.approval_ref if authorization else None,
            )

        # Final safety: do not execute scan argv in this milestone without
        # allow_real_scanner_execution already true — still double-check.
        assert authorization is not None
        if not authorization.allow_real_scanner_execution:
            return blocked_result(
                spec,
                reason="real_scanner_execution_not_flagged",
                installed=True,
                version=info.version,
                path=info.path,
                approval_ref=authorization.approval_ref,
            )

        timeout = min(float(spec.timeout), float(authorization.max_timeout_seconds))
        # ZAP.bat requires java on PATH; inject known lab JDK when present (no silent mock).
        run_env = None
        run_cwd = None
        if spec.tool_id == "zap_passive_or_active":
            import os
            from pathlib import Path

            java_home = Path(r"C:\Program Files\Microsoft\jdk-17.0.21.21-hotspot")
            if java_home.is_dir() and (java_home / "bin" / "java.exe").is_file():
                run_env = os.environ.copy()
                run_env["JAVA_HOME"] = str(java_home)
                run_env["PATH"] = str(java_home / "bin") + os.pathsep + run_env.get("PATH", "")
            zap_dir = Path(info.path).resolve().parent
            if zap_dir.is_dir():
                run_cwd = str(zap_dir)
        cap = run_captured(argv, timeout=timeout, cwd=run_cwd, env=run_env)
        raw_combo = b"-----STDOUT-----\n" + (cap.stdout or b"") + b"\n-----STDERR-----\n" + (cap.stderr or b"")
        classification = (
            ExecutionClassification.FAILED
            if cap.timed_out or cap.error
            else ExecutionClassification.REAL_LAB_EXECUTION
        )
        return ToolExecutionResult(
            tool_id=spec.tool_id,
            tool_kind=spec.tool_kind,
            classification=classification,
            ok=(not cap.timed_out) and cap.error is None and cap.exit_code == 0,
            installed=True,
            version=info.version,
            executable_path=info.path,
            target_reference=str(arguments.get("target") or arguments.get("target_url") or "") or None,
            approval_ref=authorization.approval_ref,
            argv=list(cap.argv),
            stdout=cap.stdout or b"",
            stderr=cap.stderr or b"",
            exit_code=cap.exit_code,
            timed_out=cap.timed_out,
            started_at=cap.started_at,
            completed_at=cap.completed_at,
            duration_ms=cap.duration_ms,
            normalized={
                "operation": op,
                "exit_code": cap.exit_code,
                "timed_out": cap.timed_out,
                "classification": classification.value,
                "stdout_bytes": len(cap.stdout or b""),
                "stderr_bytes": len(cap.stderr or b""),
                "combined_preview": raw_combo[:2000].decode("utf-8", errors="replace"),
            },
            structured=None,
            errors=[cap.error] if cap.error else [],
            limitations=[
                "REAL_LAB_EXECUTION — raw stdout/stderr preserved in artifact store when captured.",
                "Scanner finding ≠ verified vulnerability.",
            ],
            is_mock=False,
        )


def build_scanner_adapters() -> dict[str, ToolAdapter]:
    return {
        "adapter_nmap": RealScannerAdapter("adapter_nmap"),
        "adapter_zap": RealScannerAdapter("adapter_zap"),
        "adapter_nuclei": RealScannerAdapter("adapter_nuclei"),
        "adapter_nikto": RealScannerAdapter("adapter_nikto"),
        "adapter_lynis": RealScannerAdapter("adapter_lynis"),
        "adapter_prowler": RealScannerAdapter("adapter_prowler"),
    }
