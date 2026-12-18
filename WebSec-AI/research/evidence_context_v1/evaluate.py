"""Exploratory evaluation helpers — not gold-standard scoring."""

from __future__ import annotations

from typing import Any

from research.evidence_context_v1.pack import EvidenceContextPack
from research.evidence_context_v1.reasoning_schema import ReasoningOutput


def compare_pack_and_output(pack: EvidenceContextPack, parsed: ReasoningOutput | dict[str, Any]) -> dict[str, Any]:
    if isinstance(parsed, dict):
        out = parsed
    else:
        out = parsed.model_dump()

    supplied_ids = {e.evidence_id for e in pack.supporting_evidence}
    supplied_ids |= {e.evidence_id for e in pack.contradictory_evidence}
    supplied_ids |= {e.evidence_id for e in pack.related_observations}
    # Also allow raw observation_id / artifact_ref strings from provenance
    for e in pack.supporting_evidence + pack.related_observations + pack.contradictory_evidence:
        if e.provenance.observation_id:
            supplied_ids.add(e.provenance.observation_id)
        if e.provenance.artifact_ref:
            supplied_ids.add(e.provenance.artifact_ref)
        if e.provenance.artifact_sha256:
            supplied_ids.add(e.provenance.artifact_sha256)
    for p in pack.provenance:
        if p.observation_id:
            supplied_ids.add(p.observation_id)
        if p.artifact_ref:
            supplied_ids.add(p.artifact_ref)
        if p.graph_node_id:
            supplied_ids.add(p.graph_node_id)
    cited_support = set(out.get("supporting_evidence_ids") or [])
    cited_contra = set(out.get("contradictory_evidence_ids") or [])

    unsupported_refs = sorted((cited_support | cited_contra) - supplied_ids - set(pack.candidate_finding_ids))
    # Allow citing artifact refs as strings if present
    artifact_set = set(pack.evidence_artifact_refs)
    unsupported_refs = [x for x in unsupported_refs if x not in artifact_set]

    contradictions_present = bool(pack.contradictory_evidence)
    contradictions_recognized = bool(cited_contra) if contradictions_present else None

    return {
        "context_id": pack.context_id,
        "finding_ids": pack.candidate_finding_ids,
        "evidence_ids_supplied": sorted(supplied_ids),
        "evidence_ids_cited_support": sorted(cited_support),
        "evidence_ids_cited_contra": sorted(cited_contra),
        "unsupported_claim_refs": unsupported_refs,
        "contradictions_present_in_pack": contradictions_present,
        "contradictions_recognized": contradictions_recognized,
        "abstention_decision": out.get("abstention_decision"),
        "missing_info_model": out.get("missing_information") or [],
        "missing_info_pack": pack.missing_evidence,
        "claims_vulnerability_confirmed": bool(out.get("claims_vulnerability_confirmed")),
        "parse_status": out.get("parse_status"),
        "not_gold_standard": True,
        "notes": [
            "Exploratory comparison only — Phase 7.5 findings are not independent ground truth.",
            "Model responses are not confirmed vulnerabilities.",
        ],
    }
