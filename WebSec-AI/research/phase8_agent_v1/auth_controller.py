"""Phase 8.22 — Authorization & Execution Controller.

Session-bound scope, risk levels, cancel/timeout/budget. LLM cannot issue auth.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

from research.autonomous_execution_v1.events import utc_now
from research.autonomous_execution_v1.policy import LAB_TARGET
from research.phase8_agent_v1.canonical_registry import get_canonical_registry


@dataclass
class ExecutionBudget:
    max_iterations: int = 6
    max_tool_calls: int = 12
    max_wall_seconds: float = 600.0
    per_tool_timeout_s: float = 120.0


@dataclass
class AuthControllerState:
    session_id: str
    operator_id: str
    target_url: str
    approved_tool_ids: list[str] = field(default_factory=list)
    approved_urls: list[str] = field(default_factory=list)
    allow_real_scanner_execution: bool = False
    authorization_id: str | None = None
    approval_ref: str | None = None
    issuer: str | None = None
    bound_at: str | None = None
    cancelled: bool = False
    budget: ExecutionBudget = field(default_factory=ExecutionBudget)
    iterations: int = 0
    tool_calls: int = 0
    started_at: str | None = None
    events: list[dict[str, Any]] = field(default_factory=list)

    def emit(self, event_type: str, **payload: Any) -> dict[str, Any]:
        ev = {
            "event_id": f"auth_{uuid4().hex[:10]}",
            "event_type": event_type,
            "timestamp": utc_now(),
            "session_id": self.session_id,
            "payload": payload,
        }
        self.events.append(ev)
        return ev


class AuthorizationExecutionController:
    """Gate every tool act: scope, permission, risk, budget, cancel."""

    def __init__(self, state: AuthControllerState):
        self.state = state
        self.registry = get_canonical_registry()

    @classmethod
    def create(
        cls,
        *,
        operator_id: str,
        target_url: str = LAB_TARGET,
        approved_tool_ids: list[str] | None = None,
        allow_real_scanner_execution: bool = False,
        budget: ExecutionBudget | None = None,
        issuer: str = "operator",
    ) -> AuthorizationExecutionController:
        if issuer.lower() in {"llm", "model", "agent", "frozen", "ai"}:
            raise ValueError("llm_cannot_issue_authorization")
        sid = f"agsess_{uuid4().hex[:12]}"
        tools = approved_tool_ids or list(
            t["tool_id"] for t in get_canonical_registry().assessment_tools()
        )
        st = AuthControllerState(
            session_id=sid,
            operator_id=operator_id,
            target_url=target_url.rstrip("/"),
            approved_tool_ids=list(tools),
            approved_urls=[target_url.rstrip("/")],
            allow_real_scanner_execution=allow_real_scanner_execution,
            authorization_id=f"authz_{uuid4().hex[:12]}",
            approval_ref=f"apr_{uuid4().hex[:8]}",
            issuer=issuer,
            bound_at=utc_now(),
            budget=budget or ExecutionBudget(),
            started_at=utc_now(),
        )
        st.emit(
            "authorization.bound",
            authorization_id=st.authorization_id,
            target_url=st.target_url,
            approved_tool_ids=st.approved_tool_ids,
            allow_real=st.allow_real_scanner_execution,
        )
        return cls(st)

    def cancel(self, reason: str = "operator_cancel") -> dict[str, Any]:
        self.state.cancelled = True
        return self.state.emit("execution.cancelled", reason=reason)

    def retarget(self, new_target_url: str) -> dict[str, Any]:
        """Target change requires re-authorization — clears prior bind."""
        old = self.state.target_url
        self.state.target_url = new_target_url.rstrip("/")
        self.state.authorization_id = None
        self.state.approval_ref = None
        self.state.bound_at = None
        return self.state.emit(
            "authorization.required_after_retarget",
            old_target=old,
            new_target=self.state.target_url,
        )

    def rebind(
        self,
        *,
        approved_tool_ids: list[str] | None = None,
        allow_real_scanner_execution: bool | None = None,
        issuer: str = "operator",
    ) -> dict[str, Any]:
        if issuer.lower() in {"llm", "model", "agent", "frozen", "ai"}:
            return {"ok": False, "error": "llm_cannot_issue_authorization"}
        if approved_tool_ids is not None:
            self.state.approved_tool_ids = list(approved_tool_ids)
        if allow_real_scanner_execution is not None:
            self.state.allow_real_scanner_execution = allow_real_scanner_execution
        self.state.authorization_id = f"authz_{uuid4().hex[:12]}"
        self.state.approval_ref = f"apr_{uuid4().hex[:8]}"
        self.state.issuer = issuer
        self.state.bound_at = utc_now()
        self.state.approved_urls = [self.state.target_url]
        self.state.emit("authorization.rebound", authorization_id=self.state.authorization_id)
        return {"ok": True, "authorization_id": self.state.authorization_id}

    def authorize_tool(
        self,
        tool_id: str,
        *,
        arguments: dict[str, Any] | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        st = self.state
        if st.cancelled:
            return {"ok": False, "error": "session_cancelled", "allowed": False}
        if not st.authorization_id:
            return {"ok": False, "error": "authorization_not_bound", "allowed": False}
        # iterations is incremented at the start of each OODA cycle; allow exactly
        # max_iterations cycles (off-by-one if using >=).
        if st.iterations > st.budget.max_iterations:
            return {"ok": False, "error": "max_iterations_exceeded", "allowed": False}
        if st.tool_calls > st.budget.max_tool_calls:
            return {"ok": False, "error": "max_tool_calls_exceeded", "allowed": False}
        if tool_id not in st.approved_tool_ids:
            return {"ok": False, "error": "tool_not_approved", "allowed": False, "tool_id": tool_id}

        spec = self.registry.get(tool_id)
        risk = self.registry.risk_level(tool_id)
        args = arguments or {}

        # Scope checks on common target fields (URL or host derived from approved lab URL)
        approved_hosts = set()
        for u in st.approved_urls + [st.target_url]:
            host = (
                str(u)
                .replace("https://", "")
                .replace("http://", "")
                .split("/")[0]
                .split(":")[0]
                .lower()
            )
            if host:
                approved_hosts.add(host)
                if host in {"127.0.0.1", "localhost"}:
                    approved_hosts.update({"127.0.0.1", "localhost"})
            approved_hosts.add(str(u).rstrip("/").lower())
        for key in ("target", "target_url", "url", "host"):
            if key in args and args[key]:
                val = str(args[key]).rstrip("/")
                val_l = val.lower()
                host = (
                    val_l.replace("https://", "")
                    .replace("http://", "")
                    .split("/")[0]
                    .split(":")[0]
                )
                if (
                    val_l not in approved_hosts
                    and host not in approved_hosts
                    and not val_l.startswith(st.target_url.lower())
                ):
                    return {
                        "ok": False,
                        "error": "target_out_of_scope",
                        "allowed": False,
                        "value": val,
                    }

        if not dry_run:
            if not st.allow_real_scanner_execution:
                return {
                    "ok": False,
                    "error": "real_scanner_execution_not_allowed",
                    "allowed": False,
                }
            if spec and getattr(spec, "active_scan", False) and risk == "HIGH":
                # Still require explicit allow flag (already checked)
                pass

        decision = {
            "ok": True,
            "allowed": True,
            "tool_id": tool_id,
            "risk_level": risk,
            "dry_run": dry_run,
            "authorization_id": st.authorization_id,
            "approval_ref": st.approval_ref,
            "timeout_s": min(
                float(getattr(spec, "timeout", 60.0) or 60.0),
                st.budget.per_tool_timeout_s,
            ),
            "session_id": st.session_id,
        }
        st.emit("authorization.tool_allowed" if decision["allowed"] else "authorization.tool_denied", **decision)
        return decision

    def record_iteration(self) -> None:
        self.state.iterations += 1

    def record_tool_call(self) -> None:
        self.state.tool_calls += 1

    def to_dict(self) -> dict[str, Any]:
        st = self.state
        return {
            "schema_version": "websec_phase8_22_auth_controller_v1.0.0",
            "session_id": st.session_id,
            "operator_id": st.operator_id,
            "target_url": st.target_url,
            "authorization_id": st.authorization_id,
            "approval_ref": st.approval_ref,
            "issuer": st.issuer,
            "approved_tool_ids": list(st.approved_tool_ids),
            "allow_real_scanner_execution": st.allow_real_scanner_execution,
            "cancelled": st.cancelled,
            "iterations": st.iterations,
            "tool_calls": st.tool_calls,
            "budget": {
                "max_iterations": st.budget.max_iterations,
                "max_tool_calls": st.budget.max_tool_calls,
                "max_wall_seconds": st.budget.max_wall_seconds,
                "per_tool_timeout_s": st.budget.per_tool_timeout_s,
            },
            "n_events": len(st.events),
        }
