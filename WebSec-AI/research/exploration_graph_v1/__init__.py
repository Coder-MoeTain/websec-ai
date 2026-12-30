"""Exploration graph v1 -- Asset -> ToolExecution -> Observation -> Finding.

A clean-room, MIT-licensed adaptation of ARTEX's asset/exploration dual-graph
idea, complementing WebSec-AI's evidence_graph_v1. No ARTEX source is copied.

It records the exploration path for the designated lab: which tool executions
ran against which assets, what observations they produced, and which findings
those observations support. Nodes are typed and edges may only connect the
correct types, so a finding is always traceable back to an asset. Pure data
structure -- no network, no execution.
"""

from __future__ import annotations

from research.exploration_graph_v1.graph import (
    NODE_ASSET,
    NODE_FINDING,
    NODE_OBSERVATION,
    NODE_TOOL_EXECUTION,
    ExplorationGraph,
    GraphError,
)

__all__ = [
    "ExplorationGraph",
    "GraphError",
    "NODE_ASSET",
    "NODE_TOOL_EXECUTION",
    "NODE_OBSERVATION",
    "NODE_FINDING",
]
