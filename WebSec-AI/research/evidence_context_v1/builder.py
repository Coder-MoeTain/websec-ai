"""Build EvidenceContextPack from Phase 7.5 Evidence Graph."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from research.evidence_context_v1.pack import AssetInfo, EvidenceContextPack, ProvenanceRef
from research.evidence_context_v1.selection import EvidenceSelector, SelectionBounds
from research.evidence_graph_v1.graph import EvidenceGraph
from research.evidence_graph_v1.ids import stable_id
from research.evidence_graph_v1.schemas import NodeType, RelType
from research.observation_layer_v1.schemas import utc_now

DEFAULT_GRAPH = (
    Path(__file__).resolve().parents[2]
    / "datasets"
    / "reports"
    / "phase7"
    / "task_7_5"
    / "evidence_graph.json"
)


class EvidenceContextBuilder:
    def __init__(
        self,
        graph: EvidenceGraph | None = None,
        *,
        graph_path: Path | None = None,
        bounds: SelectionBounds | None = None,
    ):
        if graph is not None:
            self.graph = graph
        else:
            path = graph_path or DEFAULT_GRAPH
            self.graph = EvidenceGraph.load(path)
        self.selector = EvidenceSelector(self.graph, bounds=bounds)
        self.assessment_id = (self.graph.meta or {}).get("source_experiment") or "asmt_phase74_lab_run_01"
        # Prefer explicit assessment id from AssessmentRun node
        for n in self.graph.nodes_of(NodeType.AssessmentRun):
            self.assessment_id = n.attributes.get("assessment_id") or self.assessment_id
            break

    def build_for_finding(
        self,
        finding_id: str,
        *,
        question: str | None = None,
    ) -> EvidenceContextPack:
        node = self.graph.get_node(finding_id)
        if not node or node.node_type != NodeType.CandidateFinding:
            raise KeyError(f"not_a_finding:{finding_id}")

        q = question or (
            "Assess this scanner-reported candidate finding using only the supplied evidence. "
            "Distinguish scanner-reported facts from your hypotheses. Do not confirm vulnerabilities "
            "without sufficient evidence. Abstain when uncertain."
        )
        sel = self.selector.select_for_finding(finding_id, question=q)

        asset = AssetInfo()
        for e in self.graph.out_edges(finding_id, RelType.OBSERVED_ON):
            n = self.graph.get_node(e.dst_id)
            if not n:
                continue
            if n.node_type == NodeType.Asset:
                asset.asset_key = n.attributes.get("asset_key")
                asset.host = n.attributes.get("host")
                asset.port = n.attributes.get("port")
            elif n.node_type == NodeType.Endpoint:
                url = n.attributes.get("url")
                if url and url not in asset.endpoints:
                    asset.endpoints.append(url)
                # also pull parent asset
                for e2 in self.graph.out_edges(n.node_id, RelType.OBSERVED_ON):
                    a = self.graph.get_node(e2.dst_id)
                    if a and a.node_type == NodeType.Asset:
                        asset.asset_key = asset.asset_key or a.attributes.get("asset_key")
                        asset.host = asset.host or a.attributes.get("host")
                        asset.port = asset.port or a.attributes.get("port")

        ctx_id = stable_id("ctx", finding_id, q[:120])
        prov = [
            ProvenanceRef(
                artifact_ref=node.provenance.artifact_ref,
                artifact_sha256=node.provenance.artifact_sha256,
                observation_id=node.provenance.observation_id,
                source_execution_id=node.provenance.source_execution_id,
                evidence_fingerprint=node.provenance.evidence_fingerprint,
                normalization_version=node.provenance.normalization_version,
                graph_node_id=finding_id,
            )
        ]
        for item in sel.supporting + sel.related_observations:
            if item.provenance.artifact_ref or item.provenance.observation_id:
                prov.append(item.provenance)

        pack = EvidenceContextPack(
            assessment_id=str(self.assessment_id),
            context_id=ctx_id,
            question=q,
            asset=asset,
            candidate_finding_ids=[finding_id],
            related_observations=sel.related_observations,
            evidence_artifact_refs=sel.artifact_refs,
            graph_relationships=sel.relationships,
            supporting_evidence=sel.supporting,
            contradictory_evidence=sel.contradictory,
            missing_evidence=sel.missing,
            omitted_evidence=sel.omitted,
            provenance=prov,
            selection_rationale=sel.rationale
            + [
                f"Primary finding title: {node.attributes.get('title')}",
                f"Finding verification_status: {node.attributes.get('verification_status')}",
                f"Identity basis: {node.attributes.get('identity_basis')}",
                f"Built_at: {utc_now()}",
            ],
            bounds={
                "max_supporting_alerts": self.selector.bounds.max_supporting_alerts,
                "max_excerpt_chars": self.selector.bounds.max_excerpt_chars,
                "max_relationships": self.selector.bounds.max_relationships,
                "include_duplicates": self.selector.bounds.include_duplicates,
            },
            uses_real_phase75_graph=True,
            fixture=False,
        )
        return pack

    def build_all_findings(self, *, question: str | None = None) -> list[EvidenceContextPack]:
        packs = []
        for f in self.graph.nodes_of(NodeType.CandidateFinding):
            packs.append(self.build_for_finding(f.node_id, question=question))
        return packs

    def pack_digest(self, pack: EvidenceContextPack) -> str:
        payload = pack.model_dump_json()
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()
