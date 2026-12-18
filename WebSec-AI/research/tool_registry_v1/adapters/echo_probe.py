"""Harmless local subprocess adapter (OFFLINE_TOOL) — demonstrates real capture."""

from __future__ import annotations

import sys
from typing import Any

from research.tool_registry_v1.adapters.base import ToolAdapter, blocked_result
from research.tool_registry_v1.authorization import AuthorizationError, check_authorization
from research.tool_registry_v1.schemas import (
    ExecutionClassification,
    LabAuthorization,
    ToolExecutionResult,
    ToolSpec,
)
from research.tool_registry_v1.subprocess_runner import run_captured


class EchoProbeAdapter(ToolAdapter):
    adapter_id = "adapter_echo_probe"

    def execute(
        self,
        spec: ToolSpec,
        arguments: dict[str, Any],
        *,
        authorization: LabAuthorization | None,
    ) -> ToolExecutionResult:
        try:
            check_authorization(spec=spec, arguments=arguments, authorization=authorization)
        except AuthorizationError as exc:
            return blocked_result(
                spec,
                reason=str(exc),
                approval_ref=authorization.approval_ref if authorization else None,
            )

        op = str(arguments.get("operation") or "echo")
        message = str(arguments.get("message") or "websec-echo-probe")
        timeout = min(float(spec.timeout), float(authorization.max_timeout_seconds) if authorization else spec.timeout)

        if op == "sleep":
            seconds = float(arguments.get("sleep_seconds") or 10)
            code = (
                "import sys,time; time.sleep(float(sys.argv[1])); print('slept')"
            )
            argv = [sys.executable, "-c", code, str(seconds)]
            # Force short timeout for test
            timeout = min(timeout, 0.3)
        elif op == "fail":
            code = int(arguments.get("exit_code") or 2)
            py = f"import sys; sys.stderr.write('probe-error\\n'); sys.exit({code})"
            argv = [sys.executable, "-c", py]
        else:
            py = (
                "import sys; "
                "sys.stdout.buffer.write(sys.argv[1].encode('utf-8')); "
                "sys.stdout.buffer.write(b'\\n'); "
                "sys.stderr.buffer.write(b'echo-probe-stderr\\n')"
            )
            argv = [sys.executable, "-c", py, message]

        cap = run_captured(argv, timeout=timeout)
        classification = (
            ExecutionClassification.FAILED
            if cap.timed_out or (cap.exit_code not in (0, None) and op != "fail")
            else ExecutionClassification.OFFLINE_TEST
        )
        if op == "fail" and not cap.timed_out:
            classification = ExecutionClassification.OFFLINE_TEST
        if cap.timed_out:
            classification = ExecutionClassification.FAILED

        return ToolExecutionResult(
            tool_id=spec.tool_id,
            tool_kind=spec.tool_kind,
            classification=classification,
            ok=(not cap.timed_out) and (cap.error is None) and (op == "fail" or cap.exit_code == 0),
            installed=True,
            version=f"python:{sys.version.split()[0]}",
            executable_path=sys.executable,
            target_reference=None,
            approval_ref=authorization.approval_ref if authorization else None,
            argv=list(cap.argv),
            stdout=cap.stdout,
            stderr=cap.stderr,
            exit_code=cap.exit_code,
            timed_out=cap.timed_out,
            started_at=cap.started_at,
            completed_at=cap.completed_at,
            duration_ms=cap.duration_ms,
            normalized={
                "operation": op,
                "stdout_text": cap.stdout.decode("utf-8", errors="replace"),
                "stderr_text": cap.stderr.decode("utf-8", errors="replace"),
                "exit_code": cap.exit_code,
                "timed_out": cap.timed_out,
                "classification": classification.value,
            },
            errors=[cap.error] if cap.error else [],
            limitations=["Harmless offline probe — not a real scanner experiment."],
            is_mock=False,
        )
