"""In-memory Evidence Graph with JSON persistence."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator

from research.evidence_graph_v1.schemas import (
    SCHEMA_VERSION,
    GraphEdge,
    GraphNode,
    NodeType,
    RelType,
    make_edge_id,
)


class EvidenceGraph:
    def __init__(self) -> None:
        self.nodes: dict[str, GraphNode] = {}
        self.edges: dict[str, GraphEdge] = {}
        self.meta: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "source": None,
        }

    def upsert_node(self, node: GraphNode) -> GraphNode:
        existing = self.nodes.get(node.node_id)
        if existing is None:
            self.nodes[node.node_id] = node
            return node
        # Merge attributes conservatively; never drop provenance fields.
        merged_attrs = {**existing.attributes, **node.attributes}
        existing.attributes = merged_attrs
        if node.provenance.artifact_ref and not existing.provenance.artifact_ref:
            existing.provenance = node.provenance
        self.nodes[node.node_id] = existing
        return existing

    def add_edge(
        self,
        rel: RelType,
        src_id: str,
        dst_id: str,
        *,
        attributes: dict[str, Any] | None = None,
        provenance=None,
        extra_key: Any = None,
    ) -> GraphEdge:
        if src_id not in self.nodes:
            raise KeyError(f"missing_src_node:{src_id}")
        if dst_id not in self.nodes:
            raise KeyError(f"missing_dst_node:{dst_id}")
        edge_id = make_edge_id(rel, src_id, dst_id, extra_key)
        edge = GraphEdge(
            edge_id=edge_id,
            rel_type=rel,
            src_id=src_id,
            dst_id=dst_id,
            attributes=attributes or {},
            provenance=provenance or self.nodes[src_id].provenance.model_copy(),
        )
        self.edges[edge_id] = edge
        return edge

    def get_node(self, node_id: str) -> GraphNode | None:
        return self.nodes.get(node_id)

    def nodes_of(self, node_type: NodeType) -> list[GraphNode]:
        return [n for n in self.nodes.values() if n.node_type == node_type]

    def edges_of(self, rel: RelType | None = None) -> list[GraphEdge]:
        if rel is None:
            return list(self.edges.values())
        return [e for e in self.edges.values() if e.rel_type == rel]

    def out_edges(self, src_id: str, rel: RelType | None = None) -> list[GraphEdge]:
        out = [e for e in self.edges.values() if e.src_id == src_id]
        if rel is not None:
            out = [e for e in out if e.rel_type == rel]
        return out

    def in_edges(self, dst_id: str, rel: RelType | None = None) -> list[GraphEdge]:
        inbound = [e for e in self.edges.values() if e.dst_id == dst_id]
        if rel is not None:
            inbound = [e for e in inbound if e.rel_type == rel]
        return inbound

    def neighbors(self, node_id: str, rel: RelType | None = None) -> list[GraphNode]:
        ids: list[str] = []
        for e in self.out_edges(node_id, rel):
            ids.append(e.dst_id)
        for e in self.in_edges(node_id, rel):
            ids.append(e.src_id)
        return [self.nodes[i] for i in ids if i in self.nodes]

    def validate_integrity(self) -> list[str]:
        errors: list[str] = []
        for e in self.edges.values():
            if e.src_id not in self.nodes:
                errors.append(f"dangling_src:{e.edge_id}:{e.src_id}")
            if e.dst_id not in self.nodes:
                errors.append(f"dangling_dst:{e.edge_id}:{e.dst_id}")
        # CandidateFinding must have provenance path
        for n in self.nodes_of(NodeType.CandidateFinding):
            prov = n.provenance
            if not (prov.artifact_ref or prov.artifact_sha256):
                errors.append(f"finding_missing_artifact:{n.node_id}")
            if not prov.observation_id and not self.out_edges(n.node_id, RelType.DERIVED_FROM):
                errors.append(f"finding_missing_observation_path:{n.node_id}")
            if not self.out_edges(n.node_id, RelType.SUPPORTED_BY) and not self.out_edges(
                n.node_id, RelType.DERIVED_FROM
            ):
                errors.append(f"finding_unanchored:{n.node_id}")
        return errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "meta": self.meta,
            "nodes": [n.model_dump() for n in self.nodes.values()],
            "edges": [e.model_dump() for e in self.edges.values()],
            "counts": {
                "nodes": len(self.nodes),
                "edges": len(self.edges),
                "by_type": {
                    t.value: len(self.nodes_of(t)) for t in NodeType
                },
                "by_rel": {
                    r.value: len(self.edges_of(r)) for r in RelType
                },
            },
        }

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> "EvidenceGraph":
        data = json.loads(path.read_text(encoding="utf-8"))
        g = cls()
        g.meta = data.get("meta") or {}
        for n in data.get("nodes") or []:
            g.nodes[n["node_id"]] = GraphNode.model_validate(n)
        for e in data.get("edges") or []:
            g.edges[e["edge_id"]] = GraphEdge.model_validate(e)
        return g

    def iter_findings(self) -> Iterator[GraphNode]:
        yield from self.nodes_of(NodeType.CandidateFinding)
