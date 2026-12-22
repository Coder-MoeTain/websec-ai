"""Gated, lab-only offensive tool harness.

Flow for every request:

  plan(tool, target, opts)
    -> authorization.validate()            (env opt-in + confirmed + lab target)
    -> target_gate.pin_and_check(target)   (hard pin to 127.0.0.1:3000)
    -> spec.lab_argv(...)                   (build argv; no payloads authored here)
    -> audit record

``execute`` runs the built argv ONLY when all of: the plan is authorized, the
mode is RUN (not the default DRY_RUN), and the tool binary is actually present.
Otherwise it returns a refusal/dry-run result and runs nothing. Nothing here
can target anything other than the designated lab.
"""

from __future__ import annotations

import shutil
import time
from dataclasses import dataclass, field
from typing import Any

from research.hardening_v1.target_gate import pin_and_check
from research.offensive_lab_v1.authorization import LabAuthorization
from research.offensive_lab_v1.tool_spec import OFFENSIVE_TOOL_SPECS, ToolSpec


@dataclass(frozen=True)
class PlanResult:
    ok: bool
    tool: str
    reason: str
    argv: tuple[str, ...] = field(default_factory=tuple)
    impact: str = ""
    target: str = ""
    dry_run: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "tool": self.tool,
            "reason": self.reason,
            "argv": list(self.argv),
            "impact": self.impact,
            "target": self.target,
            "dry_run": self.dry_run,
        }


class OffensiveLabHarness:
    def __init__(self) -> None:
        self._audit: list[dict[str, Any]] = []

    @property
    def audit(self) -> list[dict[str, Any]]:
        return list(self._audit)

    def _record(self, event: str, data: dict[str, Any]) -> None:
        self._audit.append({"ts": time.time(), "event": event, **data})

    def plan(
        self,
        tool: str,
        target: str,
        *,
        authorization: LabAuthorization | None,
        opts: dict[str, Any] | None = None,
    ) -> PlanResult:
        opts = dict(opts or {})
        spec: ToolSpec | None = OFFENSIVE_TOOL_SPECS.get(tool)
        if spec is None:
            self._record("plan_refused", {"tool": tool, "reason": "unknown_tool"})
            return PlanResult(False, tool, "unknown_tool", target=target)

        if authorization is None:
            self._record("plan_refused", {"tool": tool, "reason": "no_authorization"})
            return PlanResult(False, tool, "no_authorization", target=target)
        authz = authorization.validate()
        if not authz.get("ok"):
            reason = str(authz.get("reason") or "unauthorized")
            self._record("plan_refused", {"tool": tool, "reason": reason})
            return PlanResult(False, tool, reason, target=target)

        pin = pin_and_check(target)
        if not pin.ok:
            self._record("plan_refused", {"tool": tool, "reason": pin.reason, "target": target})
            return PlanResult(False, tool, f"target_not_lab:{pin.reason}", target=target)
        lab_target = pin.url or target

        argv = tuple(spec.lab_argv(lab_target, opts))
        self._record(
            "plan_ok",
            {"tool": tool, "impact": spec.impact, "target": lab_target, "argv": list(argv)},
        )
        return PlanResult(
            ok=True,
            tool=tool,
            reason="planned_dry_run",
            argv=argv,
            impact=spec.impact,
            target=lab_target,
            dry_run=True,
        )

    def execute(
        self,
        tool: str,
        target: str,
        *,
        authorization: LabAuthorization | None,
        opts: dict[str, Any] | None = None,
        allow_execute: bool = False,
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        plan = self.plan(tool, target, authorization=authorization, opts=opts)
        if not plan.ok:
            return {"ok": False, "ran": False, "reason": plan.reason, "plan": plan.to_dict()}
        if not allow_execute:
            return {"ok": True, "ran": False, "reason": "dry_run_default", "plan": plan.to_dict()}
        binary = plan.argv[0] if plan.argv else tool
        if shutil.which(binary) is None:
            self._record("execute_skipped", {"tool": tool, "reason": "tool_not_installed"})
            return {"ok": True, "ran": False, "reason": "tool_not_installed", "plan": plan.to_dict()}
        # Execution is intentionally delegated to the operator-installed binary,
        # pinned to the lab target already validated above. Kept out of unit
        # tests; the harness only reaches here under explicit opt-in.
        import subprocess  # noqa: PLC0415

        self._record("execute_run", {"tool": tool, "target": plan.target, "argv": list(plan.argv)})
        try:
            proc = subprocess.run(  # noqa: S603
                list(plan.argv),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "ran": False, "reason": f"execution_error:{exc}", "plan": plan.to_dict()}
        return {
            "ok": True,
            "ran": True,
            "reason": "executed",
            "returncode": proc.returncode,
            "stdout_tail": (proc.stdout or "")[-4000:],
            "stderr_tail": (proc.stderr or "")[-2000:],
            "plan": plan.to_dict(),
        }
