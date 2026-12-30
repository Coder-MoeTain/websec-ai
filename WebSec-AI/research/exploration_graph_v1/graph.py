"""Typed exploration graph. Pure, append-only, traceable."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

NODE_ASSET = "asset"
NODE_TOOL_EXECUTION = "tool_execution"
NODE_OBSERVATION = "observation"
NODE_FINDING = "finding"

# Allowed parent type for each node type (the exploration chain).
_PARENT_OF = {
    NODE_TOOL_EXECUTION: NODE_ASSET,
    NODE_OBSERVATION: NODE_TOOL_EXECUTION,
    NODE_FINDING: NODE_OBSERVATION,
}


class GraphError(ValueError):
    pass


@dataclass
class _Node:
    node_id: str
    node_type: str
    parent: str | None
    attrs: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"node_id": self.node_id, "node_type": self.node_type, "parent": self.parent, "attrs": self.attrs}


class ExplorationGraph:
    def __init__(self, root: str | os.PathLike[str] | None = None) -> None:
        self._root = Path(root) if root is not None else None
        self._nodes: dict[str, _Node] = {}
        self._load()

    @property
    def _file(self) -> Path | None:
        return (self._root / "exploration_graph.json") if self._root else None

    def _load(self) -> None:
        f = self._file
        if f and f.is_file():
            for raw in json.loads(f.read_text(encoding="utf-8")):
                n = _Node(raw["node_id"], raw["node_type"], raw.get("parent"), dict(raw.get("attrs") or {}))
                self._nodes[n.node_id] = n

    def _save(self) -> None:
        f = self._file
        if not f:
            return
        self._root.mkdir(parents=True, exist_ok=True)  # type: ignore[union-attr]
        f.write_text(json.dumps([n.to_dict() for n in self._nodes.values()], indent=2), encoding="utf-8")

    def _add(self, node_id: str, node_type: str, parent: str | None, attrs: dict[str, Any]) -> _Node:
        node_id = str(node_id).strip()
        if not node_id:
            raise GraphError(f"{node_type} requires a non-empty id")
        if node_id in self._nodes:
            raise GraphError(f"node already exists: {node_id}")
        expected_parent = _PARENT_OF.get(node_type)
        if expected_parent is not None:
            if parent is None:
                raise GraphError(f"{node_type} requires a {expected_parent} parent")
            p = self._nodes.get(parent)
            if p is None:
                raise GraphError(f"parent not found: {parent}")
            if p.node_type != expected_parent:
                raise GraphError(f"{node_type} must attach to a {expected_parent}, not {p.node_type}")
        node = _Node(node_id, node_type, parent, dict(attrs))
        self._nodes[node_id] = node
        self._save()
        return node

    def add_asset(self, asset_id: str, **attrs: Any) -> None:
        self._add(asset_id, NODE_ASSET, None, attrs)

    def add_tool_execution(self, exec_id: str, asset_id: str, **attrs: Any) -> None:
        self._add(exec_id, NODE_TOOL_EXECUTION, asset_id, attrs)

    def add_observation(self, obs_id: str, exec_id: str, **attrs: Any) -> None:
        self._add(obs_id, NODE_OBSERVATION, exec_id, attrs)

    def add_finding(self, finding_id: str, obs_id: str, **attrs: Any) -> None:
        self._add(finding_id, NODE_FINDING, obs_id, attrs)

    def path_to_finding(self, finding_id: str) -> list[dict[str, Any]]:
        """Return [asset, tool_execution, observation, finding] for a finding."""
        node = self._nodes.get(finding_id)
        if node is None or node.node_type != NODE_FINDING:
            raise GraphError(f"not a finding: {finding_id}")
        chain: list[_Node] = []
        cur: _Node | None = node
        while cur is not None:
            chain.append(cur)
            cur = self._nodes.get(cur.parent) if cur.parent else None
        chain.reverse()  # asset ... finding
        return [n.to_dict() for n in chain]

    def findings_for_asset(self, asset_id: str) -> list[str]:
        if asset_id not in self._nodes:
            raise GraphError(f"asset not found: {asset_id}")
        out = []
        for n in self._nodes.values():
            if n.node_type == NODE_FINDING:
                path = self.path_to_finding(n.node_id)
                if path and path[0]["node_id"] == asset_id:
                    out.append(n.node_id)
        return out

    def assets(self) -> list[str]:
        return [n.node_id for n in self._nodes.values() if n.node_type == NODE_ASSET]

    def coverage(self) -> dict[str, Any]:
        tested, untested = [], []
        for asset_id in self.assets():
            (tested if self.findings_for_asset(asset_id) else untested).append(asset_id)
        return {"assets": len(self.assets()), "with_findings": tested, "without_findings": untested}
