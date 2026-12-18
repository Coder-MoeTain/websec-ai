"""Validate recommendations against the tool registry and evidence rules."""

from __future__ import annotations

from typing import Any

from research.finding_recommendation_v1.evidence import validate_evidence_refs
from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs
from research.tool_registry_v1.status import WEB_LAB_OUT_OF_SCOPE_IDS


def known_tool_ids(registry: UnifiedToolRegistry | None = None) -> set[str]:
    reg = registry or UnifiedToolRegistry(build_default_specs())
    return {s.tool_id for s in reg.list()}


def validate_recommended_tool(
    tool_id: str | None,
    *,
    registry: UnifiedToolRegistry | None = None,
    allow_out_of_scope: bool = False,
) -> tuple[bool, str, str | None]:
    """Return (ok, recommendation_status_or_VALIDATED, reason)."""
    if not tool_id:
        return False, "REJECTED_UNKNOWN_TOOL", "missing_recommended_tool_id"
    ids = known_tool_ids(registry)
    if tool_id not in ids:
        return False, "REJECTED_UNKNOWN_TOOL", f"unknown_tool:{tool_id}"
    if not allow_out_of_scope and tool_id in WEB_LAB_OUT_OF_SCOPE_IDS:
        return False, "REJECTED_OUT_OF_SCOPE", f"tool_out_of_scope_for_web_lab:{tool_id}"
    return True, "VALIDATED", None


def validate_recommendation_payload(
    *,
    finding: dict[str, Any],
    recommended_tool_id: str | None,
    evidence_refs: list[str] | None,
    registry: UnifiedToolRegistry | None = None,
) -> dict[str, Any]:
    ok_tool, status_tool, reason_tool = validate_recommended_tool(
        recommended_tool_id, registry=registry
    )
    ok_ev, accepted_refs, reason_ev = validate_evidence_refs(finding, evidence_refs)
    if not ok_ev:
        # Missing evidence → abstain; fabricated/unknown refs → reject
        status_ev = (
            "ABSTAINED"
            if reason_ev in {"no_evidence_refs_on_finding", "empty_evidence_refs"}
            else "REJECTED_INVALID_EVIDENCE"
        )
        return {
            "ok": False,
            "recommendation_status": status_ev,
            "reason": reason_ev,
            "evidence_refs": [],
            "registry_validated": False,
        }
    if not ok_tool:
        return {
            "ok": False,
            "recommendation_status": status_tool,
            "reason": reason_tool,
            "evidence_refs": accepted_refs,
            "registry_validated": False,
        }
    return {
        "ok": True,
        "recommendation_status": "AWAITING_REVIEW",
        "reason": None,
        "evidence_refs": accepted_refs,
        "registry_validated": True,
    }
