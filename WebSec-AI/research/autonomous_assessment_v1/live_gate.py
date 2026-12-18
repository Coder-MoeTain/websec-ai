"""LIVE capability gates — Milestone A enables subprocess when explicitly opted in.

Feature availability (env) is separate from Operator AgentAuthorization.
"""

from __future__ import annotations

import os
from typing import Any

from research.authorization_v1.boundary import enforce_authorization
from research.authorization_v1.schema import AgentAuthorization
from research.autonomous_execution_v1.policy import LAB_TARGET
from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs
from research.tool_registry_v1.schemas import ToolKind


def live_scan_env_open() -> bool:
    return os.environ.get("WEBSEC_CC_ALLOW_LIVE_SCAN", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }


def milestone_a_live_enabled() -> bool:
    """Explicit Milestone A opt-in for real subprocess launch."""
    return os.environ.get("WEBSEC_MILESTONE_A_LIVE", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }


def _tool_needs_real_scanner(tool_id: str) -> bool:
    reg = UnifiedToolRegistry(build_default_specs())
    spec = reg.get(tool_id)
    if spec is None:
        return True
    return spec.tool_kind == ToolKind.REAL_TOOL and bool(spec.active_scan)


def evaluate_live_gates(
    *,
    authorization: AgentAuthorization | None,
    tool_id: str,
    arguments: dict[str, Any],
    session_id: str,
    target_url: str,
) -> dict[str, Any]:
    """Return structured LIVE readiness. Does not launch scanners by itself."""
    reasons: list[str] = []
    needs_real = _tool_needs_real_scanner(tool_id)

    if authorization is None:
        reasons.append("authorization_required")
    if target_url.rstrip("/") != LAB_TARGET.rstrip("/"):
        reasons.append("target_out_of_scope")
    if needs_real and not live_scan_env_open():
        reasons.append("WEBSEC_CC_ALLOW_LIVE_SCAN_not_set")
    if (
        needs_real
        and authorization is not None
        and not authorization.allow_real_scanner_execution
    ):
        reasons.append("allow_real_scanner_execution_false")
    if not milestone_a_live_enabled():
        reasons.append("WEBSEC_MILESTONE_A_LIVE_not_set")

    decision = None
    if authorization is not None:
        decision = enforce_authorization(
            auth=authorization,
            tool_id=tool_id,
            arguments=arguments,
            session_id=session_id,
        )
        # For DRY_RUN-style allow_real soft denials on LIVE real tools, keep hard list
        if not decision.allowed:
            # Soft: real_scanner_execution_not_flagged already covered above for needs_real
            hard_reasons = [
                r
                for r in decision.reasons
                if not (
                    not needs_real and "real_scanner_execution_not_flagged" in str(r)
                )
            ]
            if hard_reasons and not decision.allowed:
                # If only soft real_scanner flag and offline tool, allow gate through auth check
                only_soft = all(
                    "real_scanner_execution_not_flagged" in str(r) for r in decision.reasons
                )
                if not (only_soft and not needs_real):
                    reasons.extend([f"auth:{r}" for r in decision.reasons])

    # Deduplicate while preserving order
    seen: set[str] = set()
    uniq: list[str] = []
    for r in reasons:
        if r not in seen:
            seen.add(r)
            uniq.append(r)
    reasons = uniq

    gates_ok = not reasons
    # Offline echo_probe LIVE: Milestone A + auth; scanners also need LIVE_SCAN env
    subprocess_allowed = gates_ok
    return {
        "gates_ok": gates_ok,
        "reasons": reasons,
        "authorization_decision": decision.to_dict() if decision else None,
        "milestone_a_enabled": milestone_a_live_enabled(),
        "live_scan_env": live_scan_env_open(),
        "needs_real_scanner": needs_real,
        "subprocess_enabled": milestone_a_live_enabled(),
        "subprocess_allowed": subprocess_allowed,
        "scanners_would_execute": bool(subprocess_allowed and needs_real),
        "deferred_reason": None if subprocess_allowed else ",".join(reasons) or "gates_closed",
    }
