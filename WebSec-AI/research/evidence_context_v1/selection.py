"""Relevance-aware evidence selection (not keyword-similarity-as-proof)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from research.evidence_context_v1.pack import EvidenceItem, OmittedEvidence
from research.evidence_graph_v1.graph import EvidenceGraph
from research.evidence_graph_v1.query import EvidenceGraphQuery
from research.evidence_graph_v1.schemas import NodeType, RelType


@dataclass
class SelectionBounds:
    max_supporting_alerts: int = 8
    max_excerpt_chars: int = 600
    max_relationships: int = 12
    max_related_findings: int = 4
    include_duplicates: bool = False  # keep canonical; note omitted dups


@dataclass
class SelectionResult:
    supporting: list[EvidenceItem] = field(default_factory=list)
    contradictory: list[EvidenceItem] = field(default_factory=list)
    related_observations: list[EvidenceItem] = field(default_factory=list)
    relationships: list[dict[str, Any]] = field(default_factory=list)
    omitted: list[OmittedEvidence] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    rationale: list[str] = field(default_factory=list)
    artifact_refs: list[str] = field(default_factory=list)


class EvidenceSelector:
    """Select evidence for a candidate finding from the Evidence Graph.

    Relevance rules (ordered):
    1. Direct SUPPORTED_BY / DERIVED_FROM provenance edges (structural).
    2. Same-endpoint RELATED_TO with shared theme attribute (graph-declared).
    3. CONTRADICTED_BY edges when present.
    4. Never invent scanner results; omit with reason when bounds exceeded.
    Keyword overlap alone is insufficient for inclusion.
    """

    def __init__(self, graph: EvidenceGraph, bounds: SelectionBounds | None = None):
        self.g = graph
        self.q = EvidenceGraphQuery(graph)
        self.bounds = bounds or SelectionBounds()

    def select_for_finding(self, finding_id: str, *, question: str = "") -> SelectionResult:
        node = self.g.get_node(finding_id)
        if not node or node.node_type != NodeType.CandidateFinding:
            raise KeyError(f"not_a_finding:{finding_id}")

        out = SelectionResult()
        out.rationale.append(
            "Structural graph edges (SUPPORTED_BY/DERIVED_FROM) are primary relevance; "
            "keyword similarity alone is not treated as proof."
        )
        if question:
            out.rationale.append(f"Assessment question provided: {question[:200]}")

        # Supporting alerts / artifacts
        evidence = self.q.evidence_for_finding(finding_id)
        alert_items: list[EvidenceItem] = []
        for s in evidence.get("supported_by") or []:
            ntype = s.get("node_type")
            attrs = s.get("attributes") or {}
            role = s.get("role")
            if ntype == "ScannerAlert":
                if attrs.get("is_exact_duplicate") and not self.bounds.include_duplicates:
                    out.omitted.append(
                        OmittedEvidence(
                            evidence_id=s["node_id"],
                            kind="scanner_alert_duplicate",
                            reason="Exact duplicate alert; canonical peer retained via DUPLICATE_OF",
                            retrievable_by_artifact_ref=node.provenance.artifact_ref,
                        )
                    )
                    continue
                alert_items.append(
                    EvidenceItem(
                        evidence_id=s["node_id"],
                        kind="scanner_alert",
                        scanner=attrs.get("scanner"),
                        title=attrs.get("title"),
                        summary=f"[{attrs.get('scanner')}] {attrs.get('title')} "
                        f"(matcher={attrs.get('matcher_name')}, severity={attrs.get('severity')})",
                        untrusted_excerpt=str(attrs.get("evidence_snippet") or "")[: self.bounds.max_excerpt_chars],
                        provenance=_prov_from_node(self.g, s["node_id"]),
                        relationship=role or "SUPPORTED_BY",
                        selection_reason="Direct SUPPORTED_BY edge from candidate finding",
                    )
                )
            elif ntype == "EvidenceArtifact":
                ref = attrs.get("artifact_ref")
                if ref and ref not in out.artifact_refs:
                    out.artifact_refs.append(ref)
                out.supporting.append(
                    EvidenceItem(
                        evidence_id=s["node_id"],
                        kind="artifact",
                        summary=f"CAS artifact {ref}",
                        untrusted_excerpt="",
                        provenance=_prov_from_node(self.g, s["node_id"]),
                        relationship=role or "SUPPORTED_BY",
                        selection_reason="Raw artifact reference for provenance",
                    )
                )

        # Bound alerts
        kept = alert_items[: self.bounds.max_supporting_alerts]
        for a in kept:
            out.supporting.append(a)
        for a in alert_items[self.bounds.max_supporting_alerts :]:
            out.omitted.append(
                OmittedEvidence(
                    evidence_id=a.evidence_id,
                    kind="scanner_alert",
                    reason=f"Exceeded max_supporting_alerts={self.bounds.max_supporting_alerts}",
                    retrievable_by_artifact_ref=node.provenance.artifact_ref,
                )
            )
        if kept:
            out.rationale.append(f"Included {len(kept)} scanner alert(s); scanner identity preserved.")

        # Observations
        for obs in self.q.related_observations(finding_id):
            out.related_observations.append(
                EvidenceItem(
                    evidence_id=obs["node_id"],
                    kind="observation",
                    scanner=(obs.get("attributes") or {}).get("tool_id"),
                    summary=f"Observation {(obs.get('attributes') or {}).get('observation_id')}",
                    provenance=_prov_from_node(self.g, obs["node_id"]),
                    relationship="DERIVED_FROM",
                    selection_reason="Linked observation via graph DERIVED_FROM",
                )
            )

        # Contradictions
        for e in self.g.out_edges(finding_id, RelType.CONTRADICTED_BY):
            n = self.g.get_node(e.dst_id)
            out.contradictory.append(
                EvidenceItem(
                    evidence_id=e.dst_id,
                    kind="candidate_finding" if n and n.node_type == NodeType.CandidateFinding else "scanner_alert",
                    title=(n.attributes.get("title") if n else None),
                    summary="Graph CONTRADICTED_BY relationship",
                    provenance=_prov_from_node(self.g, e.dst_id),
                    relationship="CONTRADICTED_BY",
                    selection_reason="Explicit contradiction edge in evidence graph",
                )
            )
        if not out.contradictory:
            out.missing.append("No CONTRADICTED_BY edges recorded for this finding in Phase 7.5 graph")
            out.rationale.append("Conflicting observations: none present in graph (absence preserved as missing_evidence).")

        # Related findings (graph RELATED_TO with justification — not keyword dump)
        rel_count = 0
        for e in self.g.out_edges(finding_id, RelType.RELATED_TO) + self.g.in_edges(finding_id, RelType.RELATED_TO):
            if rel_count >= self.bounds.max_related_findings:
                other = e.dst_id if e.src_id == finding_id else e.src_id
                out.omitted.append(
                    OmittedEvidence(
                        evidence_id=other,
                        kind="related_finding",
                        reason=f"Exceeded max_related_findings={self.bounds.max_related_findings}",
                    )
                )
                continue
            other = e.dst_id if e.src_id == finding_id else e.src_id
            just = (e.attributes or {}).get("justification") or "RELATED_TO"
            theme = (e.attributes or {}).get("theme")
            # Require graph justification / theme — skip bare edges without rationale
            if not just and not theme:
                out.omitted.append(
                    OmittedEvidence(
                        evidence_id=other,
                        kind="related_finding",
                        reason="RELATED_TO without justification/theme omitted (keyword-only insufficient)",
                    )
                )
                continue
            out.relationships.append(
                {
                    "rel_type": "RELATED_TO",
                    "edge_id": e.edge_id,
                    "other_node": other,
                    "justification": just,
                    "theme": theme,
                }
            )
            rel_count += 1

        # Cap relationship dump
        if len(out.relationships) > self.bounds.max_relationships:
            for r in out.relationships[self.bounds.max_relationships :]:
                out.omitted.append(
                    OmittedEvidence(
                        evidence_id=r.get("edge_id") or "rel",
                        kind="graph_relationship",
                        reason="Exceeded max_relationships",
                    )
                )
            out.relationships = out.relationships[: self.bounds.max_relationships]

        # Artifact refs from finding provenance
        if node.provenance.artifact_ref and node.provenance.artifact_ref not in out.artifact_refs:
            out.artifact_refs.append(node.provenance.artifact_ref)

        # Missing evidence heuristics (honest gaps)
        if node.attributes.get("verification_status") == "insufficient_evidence":
            out.missing.append("Human review not completed; evidence may be informational noise")
        scanners = node.attributes.get("source_scanners") or []
        if "zap_passive_or_active" in scanners:
            out.missing.append("ZAP full Automation Framework report is sidecar-only; pack uses reduced alerts JSON")
        out.missing.append("Independent human confirmation absent")
        out.missing.append("No active exploit validation performed in Phase 7.4 scope")

        out.rationale.append(
            f"Omitted {len(out.omitted)} evidence item(s) under bounds; retrievable by artifact_ref where noted."
        )
        return out

    def fetch_artifact_excerpt(self, artifact_ref: str, *, obs_root, max_chars: int = 800) -> str:
        """Allow retrieval of additional evidence by artifact ID (raw CAS)."""
        import base64
        import json
        from pathlib import Path

        root = Path(obs_root)
        sha = artifact_ref.removeprefix("cas:sha256:").lower()
        path = root / "cas" / sha[:2] / sha[2:4] / sha
        if not path.is_file():
            raise FileNotFoundError(f"missing_artifact:{artifact_ref}")
        env = json.loads(path.read_text(encoding="utf-8"))
        text = env.get("stdout_utf8") or ""
        if not text and env.get("stdout_b64"):
            text = base64.b64decode(env["stdout_b64"]).decode("utf-8", errors="replace")
        return text[:max_chars]


def _prov_from_node(g: EvidenceGraph, node_id: str):
    from research.evidence_context_v1.pack import ProvenanceRef

    n = g.get_node(node_id)
    if not n:
        return ProvenanceRef(graph_node_id=node_id)
    p = n.provenance
    return ProvenanceRef(
        artifact_ref=p.artifact_ref,
        artifact_sha256=p.artifact_sha256,
        observation_id=p.observation_id,
        source_execution_id=p.source_execution_id,
        evidence_fingerprint=p.evidence_fingerprint,
        normalization_version=p.normalization_version,
        graph_node_id=node_id,
    )
