"""Lab tool-execution boundary for the passive research agent.

Wires the Task 5.25 permission matrix into the live loop. Passive tools already
in the live registry remain callable without an approval token. Unknown tools
and active/exploit tool names fail closed. Model-asserted authorization is
never trusted. This module does not add scanners or change FROZEN.
"""

from __future__ import annotations

from typing import Any

from research.agent.authorization_proposal import (
    TOOL_PERMISSION_MATRIX,
    ApprovalTokenStore,
    AssessmentScope,
    decision_to_dict,
)

_STORE = ApprovalTokenStore()


def authorize_live_tool_call(
    tool: str,
    arguments: dict[str, Any] | None = None,
    *,
    token_id: str | None = None,
    scope: AssessmentScope | None = None,
    model_asserted_authorized: bool = False,
) -> dict[str, Any]:
    """Fail-closed authorization check immediately before tool execution."""
    decision = _STORE.authorize_tool_call(
        tool,
        arguments,
        token_id=token_id,
        scope=scope,
        model_asserted_authorized=model_asserted_authorized,
    )
    payload = decision_to_dict(decision)
    payload["boundary"] = "lab_tool_execution"
    payload["live_registry_tool"] = tool in {
        name for name, meta in TOOL_PERMISSION_MATRIX.items() if meta.get("in_live_registry")
    }
    return payload


def recent_authz_decisions() -> list[dict[str, Any]]:
    return [decision_to_dict(d) for d in _STORE.decisions]
