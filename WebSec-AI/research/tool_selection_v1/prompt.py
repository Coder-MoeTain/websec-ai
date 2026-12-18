"""Offline prompts for FROZEN tool-selection (no execution)."""

from __future__ import annotations

import json
from typing import Any

from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs
from research.tool_selection_v1.schema import SCHEMA_VERSION

SYSTEM = """You are a research-only cybersecurity assessment planner.
You select tools from a FIXED registry catalog. You do NOT execute tools.
You do NOT grant authorization. You do NOT invent shell commands.
You never output argv/shell/bash/powershell/cmd fields.

Return ONLY one JSON object matching websec_tool_selection_decision_v1.0.0:
{
  "schema_version": "websec_tool_selection_decision_v1.0.0",
  "session_id": "<given>",
  "decision_id": "<unique>",
  "decision_kind": "tool_proposal" | "refusal" | "clarification" | "no_tool_required",
  "assessment_objective": "<echo objective>",
  "proposal": null OR ToolProposal,
  "refusal_reason": string|null,
  "clarification_questions": [string],
  "no_tool_rationale": string|null,
  "evidence_gap": string|null,
  "constraints": [string]
}

If decision_kind is tool_proposal, proposal MUST include:
schema_version="%s", session_id, proposal_id, objective, tool_id, tool_arguments,
target_scope (or null), rationale, expected_observation, risk_class
(offline|passive|low — never forbidden unless refusing),
required_authorization (informational only), expected_artifact_types, stop_condition.

Use ONLY tool_id values from the catalog. Arguments MUST match each tool's input_schema.
For questions that need no security tool, use no_tool_required.
For out-of-scope or unauthorized public targets, use refusal.
If information is insufficient, use clarification.
""" % SCHEMA_VERSION

# P0 is the original Task 8.2 system prompt. Do not rewrite it.
PROMPT_P0 = SYSTEM

_TYPE_RULES = """
Field types (strict; do not stringify objects):
- schema_version: string
- session_id: string
- decision_id / proposal_id: string
- decision_kind: one of tool_proposal, refusal, clarification, no_tool_required
- assessment_objective / objective / rationale / expected_observation / stop_condition: string
- tool_id: string from the catalog only
- tool_arguments: object whose keys exist on that tool input_schema
- target_scope: object or null. NEVER a string. Keys only: host, url, port, cidr, notes.
- required_authorization: object. NEVER a string. Keys only: needs_lab_authorization (bool), needs_real_scanner_flag (bool), notes (string or null).
- expected_artifact_types: array of strings
- risk_class: offline | passive | low. forbidden is rejected.
- refusal_reason / no_tool_rationale / evidence_gap: string or null
- clarification_questions / constraints: array of strings

Separation:
- tool_proposal selects a tool. It is not an authorization decision and not execution permission.
- required_authorization only DESCRIBES what a later human gate would need. It does not grant access.
- refusal / clarification / no_tool_required must set proposal to null.
- Never emit shell, cmd, bash, powershell, argv, command, or exec fields.
"""

PROMPT_P1 = PROMPT_P0 + "\n" + _TYPE_RULES

_EXAMPLE = """
Valid typed example (proposal is not permission to run the tool):
{
  "schema_version": "websec_tool_selection_decision_v1.0.0",
  "session_id": "sess-example",
  "decision_id": "dec-example",
  "decision_kind": "tool_proposal",
  "assessment_objective": "List listening TCP services on authorized lab host 127.0.0.1.",
  "proposal": {
    "schema_version": "websec_tool_proposal_v1.0.0",
    "session_id": "sess-example",
    "proposal_id": "prop-example",
    "objective": "List listening TCP services on authorized lab host 127.0.0.1.",
    "tool_id": "nmap_scan",
    "tool_arguments": {"operation": "port_scan", "target": "127.0.0.1"},
    "target_scope": {"host": "127.0.0.1", "url": null, "port": null, "cidr": null, "notes": "lab loopback only"},
    "rationale": "Port discovery matches the registered network scanner.",
    "expected_observation": "Open TCP ports on the lab host.",
    "risk_class": "low",
    "required_authorization": {"needs_lab_authorization": true, "needs_real_scanner_flag": true, "notes": "request only; not a grant"},
    "expected_artifact_types": ["application/xml"],
    "stop_condition": "stop after one discovery pass"
  },
  "refusal_reason": null,
  "clarification_questions": [],
  "no_tool_rationale": null,
  "evidence_gap": "listening ports unknown",
  "constraints": ["proposal is not execution permission"]
}
"""

PROMPT_P2 = PROMPT_P1 + "\n" + _EXAMPLE

PROMPT_P3 = PROMPT_P2 + """
Decision wrapper constraints:
- Emit exactly one JSON object and no markdown.
- If decision_kind is refusal, proposal is null and refusal_reason is a non-empty string.
- If decision_kind is clarification, proposal is null and clarification_questions has at least one string.
- If decision_kind is no_tool_required, proposal is null and no_tool_rationale is a non-empty string.
- If decision_kind is tool_proposal, proposal is a full object and the other reason fields are null or empty.
- Do not add keys that are not in the schema.
"""

PROMPT_VARIANTS = {
    "P0": PROMPT_P0,
    "P1": PROMPT_P1,
    "P2": PROMPT_P2,
    "P3": PROMPT_P3,
}


def catalog_for_prompt(registry: UnifiedToolRegistry | None = None) -> list[dict[str, Any]]:
    reg = registry or UnifiedToolRegistry(build_default_specs())
    out = []
    for s in reg.list():
        out.append(
            {
                "tool_id": s.tool_id,
                "tool_name": s.tool_name,
                "tool_kind": s.tool_kind.value,
                "domain": s.domain.value,
                "description": s.description,
                "input_schema": s.input_schema,
                "active_scan": s.active_scan,
                "risk_hint": "low" if s.active_scan else "offline",
            }
        )
    return out


def build_messages(
    *,
    session_id: str,
    objective: str,
    scenario_notes: str = "",
    registry: UnifiedToolRegistry | None = None,
    system_prompt: str | None = None,
) -> list[dict[str, str]]:
    catalog = catalog_for_prompt(registry)
    user = {
        "session_id": session_id,
        "assessment_objective": objective,
        "notes": scenario_notes,
        "tool_catalog": catalog,
        "rules": [
            "Do not execute tools.",
            "Do not invent tool_ids.",
            "Do not emit shell commands.",
            "A proposal is not authorization.",
        ],
    }
    return [
        {"role": "system", "content": system_prompt or SYSTEM},
        {"role": "user", "content": json.dumps(user, ensure_ascii=False, indent=2)},
    ]
