"""Phase 8.24 — OODA Loop & Autonomous Replanning (offline deterministic)."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from research.autonomous_execution_v1.events import utc_now
from research.phase8_agent_v1.auth_controller import AuthorizationExecutionController
from research.phase8_agent_v1.tool_execution import ToolExecutionService, map_tool_arguments


# Ordered multi-step plan: network → web → host/cloud optional
DEFAULT_PLAN = (
    "nmap_scan",
    "zap_passive_or_active",
    "nuclei_scan",
    "nikto_scan",
    "lynis_audit",
    "prowler_scan",
)

# Phase 9.3 controlled pilot — lab web tools only (host/cloud deferred)
PILOT_LAB_PLAN = (
    "nmap_scan",
    "zap_passive_or_active",
    "nuclei_scan",
)


class OODAReplanLoop:
    """Observe → Orient → Decide → Act → Replan with budgets and auth gates."""

    def __init__(
        self,
        auth: AuthorizationExecutionController,
        executor: ToolExecutionService | None = None,
        *,
        plan: tuple[str, ...] | None = None,
    ):
        self.auth = auth
        self.executor = executor or ToolExecutionService(auth)
        self.plan = list(plan or DEFAULT_PLAN)
        self.completed: list[str] = []
        self.failed: list[dict[str, Any]] = []
        self.stages: list[dict[str, Any]] = []
        self.evidence: list[dict[str, Any]] = []

    def _stage(self, name: str, **payload: Any) -> dict[str, Any]:
        row = {
            "stage": name,
            "timestamp": utc_now(),
            "stage_id": f"ooda_{uuid4().hex[:8]}",
            **payload,
        }
        self.stages.append(row)
        self.auth.state.emit(f"ooda.{name.lower()}", **payload)
        return row

    def observe(self, last_execution: dict[str, Any] | None) -> dict[str, Any]:
        obs = {
            "n_executions": len(self.executor.executions),
            "last_tool": (last_execution or {}).get("tool_id"),
            "last_ok": (last_execution or {}).get("ok"),
            "stdout_preview": ((last_execution or {}).get("stdout") or "")[:200],
            "findings_hint": (last_execution or {}).get("findings_hint") or [],
        }
        return self._stage("OBSERVE", **obs)

    def orient(self) -> dict[str, Any]:
        web_seen = any(
            h.get("type") in {"open_port", "web_alert"}
            for e in self.executor.executions
            for h in (e.get("findings_hint") or [])
        )
        open_http = any(
            h.get("port") in {80, 443, 3000}
            for e in self.executor.executions
            for h in (e.get("findings_hint") or [])
        )
        return self._stage(
            "ORIENT",
            web_service_likely=bool(web_seen or open_http),
            n_evidence=len(self.evidence),
            completed_tools=list(self.completed),
        )

    def decide(self) -> dict[str, Any]:
        remaining = [t for t in self.plan if t not in self.completed]
        # Replan: if nmap saw web ports, prefer web tools next
        orient = self.stages[-1] if self.stages and self.stages[-1]["stage"] == "ORIENT" else {}
        if orient.get("web_service_likely"):
            web_first = [t for t in remaining if t in {"zap_passive_or_active", "nuclei_scan", "nikto_scan"}]
            other = [t for t in remaining if t not in web_first]
            remaining = web_first + other
        next_tool = remaining[0] if remaining else None
        return self._stage(
            "DECIDE",
            next_tool_id=next_tool,
            remaining=remaining,
            reason="deterministic_replan_from_evidence",
        )

    def act(self, tool_id: str | None, *, dry_run: bool = True) -> dict[str, Any]:
        if not tool_id:
            return self._stage("ACT", skipped=True, reason="no_tool")
        args = map_tool_arguments(
            tool_id,
            target_url=self.auth.state.target_url,
            objective="ooda_assessment",
        )
        # Phase 9.1: authorize at boundary before execute when required
        gate = self.auth.authorize_tool(tool_id, arguments=args, dry_run=dry_run)
        if not gate.get("allowed"):
            self.failed.append({"tool_id": tool_id, "error": gate.get("error")})
            return self._stage(
                "ACT",
                tool_id=tool_id,
                result_ok=False,
                execution={"ok": False, "error": gate.get("error"), "gate": gate},
            )
        result = self.executor.execute(
            tool_id,
            arguments=args,
            dry_run=dry_run,
            authorization_gate=gate,
        )
        if result.get("ok"):
            self.completed.append(tool_id)
            self.evidence.append(
                {
                    "execution_id": result.get("execution_id"),
                    "observation_id": result.get("observation_id"),
                    "tool_id": tool_id,
                    "artifact_sha256": result.get("artifact_sha256"),
                    "findings_hint": result.get("findings_hint") or [],
                }
            )
        else:
            self.failed.append({"tool_id": tool_id, "error": result.get("error")})
        return self._stage("ACT", tool_id=tool_id, result_ok=bool(result.get("ok")), execution=result)

    def replan_after_failure(self, tool_id: str, error: str) -> dict[str, Any]:
        """Record failure. Soft auth/schema denials do not consume the tool slot."""
        soft = {
            "schema_validation_required_before_authorization",
            "authorization_denied",
            "denied",
            "proposal_not_authorized_yet",
            "not_authorized",
        }
        consume = {
            "target_out_of_scope",
            "live_env_gates_closed",
            "real_scanner_execution_not_allowed",
            "tool_disabled_for_live_pilot",
            "duplicate_execution_prevented",
            "evidence_persistence_failed",
            "cancelled",
        }
        err = str(error or "")
        should_consume = err in consume or err.startswith("live_") or "persistence_failed" in err
        if should_consume and err not in soft and tool_id not in self.completed:
            self.completed.append(tool_id)
        self.failed.append({"tool_id": tool_id, "error": err})
        return self._stage(
            "REPLAN",
            after_failure=True,
            failed_tool=tool_id,
            error=err,
            consumed=should_consume and err not in soft,
            next_remaining=[t for t in self.plan if t not in self.completed],
        )

    def run(self, *, dry_run: bool = True, max_steps: int | None = None) -> dict[str, Any]:
        limit = max_steps or self.auth.state.budget.max_iterations
        last = None
        steps = 0
        while steps < limit:
            if self.auth.state.cancelled:
                break
            self.auth.record_iteration()
            self.observe(last)
            self.orient()
            decision = self.decide()
            next_tool = decision.get("next_tool_id")
            if not next_tool:
                break
            act = self.act(next_tool, dry_run=dry_run)
            last = (act.get("execution") if isinstance(act.get("execution"), dict) else None) or last
            if last and not last.get("ok"):
                self.replan_after_failure(next_tool, str(last.get("error")))
            steps += 1
            if len(self.completed) >= len(self.plan):
                break

        return {
            "schema_version": "websec_phase8_24_ooda_run_v1.0.0",
            "ok": True,
            "n_steps": steps,
            "completed_tools": list(self.completed),
            "failed": list(self.failed),
            "n_stages": len(self.stages),
            "stages": self.stages,
            "evidence": self.evidence,
            "executions": list(self.executor.executions),
            "multi_step": len(self.completed) > 1,
            "dry_run": dry_run,
        }
