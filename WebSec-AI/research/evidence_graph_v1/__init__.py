"""Research-only Evidence Graph (Task 7.5).

Connects scanner executions, immutable CAS artifacts, observations, assets,
scanner alerts, candidate findings, and human-review state.

Not wired into default Model Chat or default Agent run_agent path.
Does not perform LLM reasoning or vulnerability confirmation.
"""

from __future__ import annotations

__schema_version__ = "websec_evidence_graph_v1.0.0"
__normalization_version__ = "phase75_normalize_v1.0.0"

from research.evidence_graph_v1.graph import EvidenceGraph
from research.evidence_graph_v1.query import EvidenceGraphQuery
from research.evidence_graph_v1.schemas import NodeType, RelType

__all__ = [
    "EvidenceGraph",
    "EvidenceGraphQuery",
    "NodeType",
    "RelType",
    "__schema_version__",
    "__normalization_version__",
]
