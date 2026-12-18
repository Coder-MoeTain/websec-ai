"""Evidence reference extraction and validation — never fabricates refs."""

from __future__ import annotations

from typing import Any


def extract_evidence_refs(finding: dict[str, Any]) -> list[str]:
    """Collect evidence refs already present on the finding / matrix enrichment."""
    refs: list[str] = []
    seen: set[str] = set()

    def add(value: Any) -> None:
        if value is None or value == "" or value == "NOT AVAILABLE":
            return
        s = str(value)
        if s in seen:
            return
        seen.add(s)
        refs.append(s)

    existing = finding.get("evidence_refs")
    if isinstance(existing, list):
        for item in existing:
            add(item)
    add(finding.get("observation_id"))
    add(finding.get("original_observation_ref"))
    add(finding.get("artifact_sha256"))
    add(finding.get("original_artifact_ref"))
    add(finding.get("evidence_graph_ref"))
    add(finding.get("scanner_execution_id"))
    return refs


def validate_evidence_refs(
    finding: dict[str, Any],
    claimed_refs: list[str] | None,
) -> tuple[bool, list[str], str | None]:
    """Validate that claimed refs are a subset of finding-backed evidence.

    Returns (ok, accepted_refs, rejection_reason).
    """
    known = set(extract_evidence_refs(finding))
    if not known:
        return False, [], "no_evidence_refs_on_finding"
    if claimed_refs is None:
        return True, sorted(known), None
    accepted: list[str] = []
    for ref in claimed_refs:
        if not ref or ref == "NOT AVAILABLE":
            continue
        if ref not in known:
            return False, [], f"fabricated_or_unknown_evidence_ref:{ref}"
        accepted.append(ref)
    if not accepted:
        return False, [], "empty_evidence_refs"
    return True, accepted, None
