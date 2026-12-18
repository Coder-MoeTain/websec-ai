"""Research-only Evidence Graph query interface."""

from __future__ import annotations

from typing import Any

from research.evidence_graph_v1.graph import EvidenceGraph
from research.evidence_graph_v1.schemas import NodeType, RelType


class EvidenceGraphQuery:
    def __init__(self, graph: EvidenceGraph):
        self.g = graph

    def findings_by_asset(self, asset_key: str | None = None) -> list[dict[str, Any]]:
        assets = self.g.nodes_of(NodeType.Asset)
        if asset_key:
            assets = [a for a in assets if a.attributes.get("asset_key") == asset_key]
        out: list[dict[str, Any]] = []
        asset_ids = {a.node_id for a in assets}
        # Findings OBSERVED_ON asset or endpoint hosted on asset
        ep_on_asset: set[str] = set()
        for e in self.g.edges_of(RelType.OBSERVED_ON):
            if e.dst_id in asset_ids and self.g.get_node(e.src_id) and self.g.get_node(e.src_id).node_type == NodeType.Endpoint:
                ep_on_asset.add(e.src_id)
        targets = asset_ids | ep_on_asset
        for f in self.g.nodes_of(NodeType.CandidateFinding):
            for e in self.g.out_edges(f.node_id, RelType.OBSERVED_ON):
                if e.dst_id in targets:
                    out.append(self._finding_summary(f.node_id))
                    break
        return out

    def findings_by_scanner(self, scanner: str) -> list[dict[str, Any]]:
        out = []
        for f in self.g.nodes_of(NodeType.CandidateFinding):
            scanners = f.attributes.get("source_scanners") or []
            if scanner in scanners:
                out.append(self._finding_summary(f.node_id))
        return out

    def evidence_for_finding(self, finding_id: str) -> dict[str, Any]:
        node = self.g.get_node(finding_id)
        if not node or node.node_type != NodeType.CandidateFinding:
            raise KeyError(f"not_a_finding:{finding_id}")
        supported = []
        for e in self.g.out_edges(finding_id, RelType.SUPPORTED_BY):
            n = self.g.get_node(e.dst_id)
            supported.append(
                {
                    "edge_id": e.edge_id,
                    "role": (e.attributes or {}).get("role"),
                    "node_id": e.dst_id,
                    "node_type": n.node_type.value if n else None,
                    "attributes": (n.attributes if n else {}),
                }
            )
        return {
            "finding": node.model_dump(),
            "supported_by": supported,
            "provenance": node.provenance.model_dump(),
        }

    def related_observations(self, finding_id: str) -> list[dict[str, Any]]:
        obs = []
        for e in self.g.out_edges(finding_id, RelType.DERIVED_FROM):
            n = self.g.get_node(e.dst_id)
            if n and n.node_type == NodeType.Observation:
                obs.append(n.model_dump())
        # Also via supporting alerts
        for e in self.g.out_edges(finding_id, RelType.SUPPORTED_BY):
            for e2 in self.g.out_edges(e.dst_id, RelType.DERIVED_FROM):
                n = self.g.get_node(e2.dst_id)
                if n and n.node_type == NodeType.Observation:
                    obs.append(n.model_dump())
        # dedupe
        seen = set()
        uniq = []
        for o in obs:
            if o["node_id"] in seen:
                continue
            seen.add(o["node_id"])
            uniq.append(o)
        return uniq

    def duplicate_relationships(self) -> list[dict[str, Any]]:
        out = []
        for e in self.g.edges_of(RelType.DUPLICATE_OF):
            out.append(
                {
                    "edge_id": e.edge_id,
                    "src": e.src_id,
                    "dst": e.dst_id,
                    "justification": (e.attributes or {}).get("justification"),
                    "src_title": (self.g.get_node(e.src_id).attributes or {}).get("title") if self.g.get_node(e.src_id) else None,
                    "dst_title": (self.g.get_node(e.dst_id).attributes or {}).get("title") if self.g.get_node(e.dst_id) else None,
                }
            )
        return out

    def evidence_path(self, finding_id: str) -> dict[str, Any]:
        """Reconstruct finding → alerts → observation → artifact → execution."""
        node = self.g.get_node(finding_id)
        if not node or node.node_type != NodeType.CandidateFinding:
            raise KeyError(f"not_a_finding:{finding_id}")

        path: dict[str, Any] = {
            "finding_id": finding_id,
            "title": node.attributes.get("title"),
            "verification_status": node.attributes.get("verification_status"),
            "provenance": node.provenance.model_dump(),
            "steps": [],
        }

        def add_step(kind: str, nid: str | None) -> None:
            if not nid:
                return
            n = self.g.get_node(nid)
            path["steps"].append(
                {
                    "kind": kind,
                    "node_id": nid,
                    "node_type": n.node_type.value if n else None,
                    "attributes": {
                        k: n.attributes.get(k)
                        for k in (
                            "tool_id",
                            "artifact_ref",
                            "sha256",
                            "observation_id",
                            "classification",
                            "title",
                            "scanner",
                            "alert_key",
                            "is_exact_duplicate",
                        )
                        if n and k in n.attributes
                    },
                }
            )

        add_step("CandidateFinding", finding_id)
        for e in self.g.out_edges(finding_id, RelType.SUPPORTED_BY):
            n = self.g.get_node(e.dst_id)
            if n and n.node_type == NodeType.ScannerAlert:
                add_step("ScannerAlert", e.dst_id)
        for e in self.g.out_edges(finding_id, RelType.DERIVED_FROM):
            n = self.g.get_node(e.dst_id)
            if not n:
                continue
            if n.node_type == NodeType.Observation:
                add_step("Observation", e.dst_id)
            elif n.node_type == NodeType.EvidenceArtifact:
                add_step("EvidenceArtifact", e.dst_id)
            elif n.node_type == NodeType.ToolExecution:
                add_step("ToolExecution", e.dst_id)

        # Verify artifact reconstructable hint
        art_ref = node.provenance.artifact_ref
        path["artifact_ref"] = art_ref
        path["observation_id"] = node.provenance.observation_id
        path["complete"] = bool(art_ref and node.provenance.observation_id)
        return path

    def _finding_summary(self, finding_id: str) -> dict[str, Any]:
        n = self.g.get_node(finding_id)
        assert n is not None
        return {
            "finding_id": finding_id,
            "title": n.attributes.get("title"),
            "severity": n.attributes.get("severity"),
            "verification_status": n.attributes.get("verification_status"),
            "source_scanners": n.attributes.get("source_scanners"),
            "identity_basis": n.attributes.get("identity_basis"),
            "artifact_ref": n.provenance.artifact_ref,
            "observation_id": n.provenance.observation_id,
        }
