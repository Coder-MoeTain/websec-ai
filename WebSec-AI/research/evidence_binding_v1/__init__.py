"""Evidence binding v1: traffic-evidence roles, versioning, and coverage ledger.

Clean-room Python reimplementation of evidence concepts from the ARTEX project
(AGPL-3.0) -- binding findings to the exact request/response traffic that
justifies them, with evidence roles and optimistic version control, plus an
asset test-coverage ledger. No ARTEX source is copied; MIT-licensed as part of
WebSec-AI.

These additions strengthen WebSec-AI's existing evidence graph
(``research/evidence_graph_v1``) and observation layer
(``research/observation_layer_v1``). They stay within the passive, lab-only
stance: nothing here captures traffic or contacts a target; it only records and
version-controls references to evidence that was already collected passively,
and never marks a finding confirmed (that remains a human action).
"""

from __future__ import annotations

from research.evidence_binding_v1.binding_store import (
    BindResult,
    EvidenceBindingStore,
)
from research.evidence_binding_v1.coverage_ledger import CoverageLedger, CoverageRecord
from research.evidence_binding_v1.traffic_roles import (
    EVIDENCE_ROLES,
    TrafficRef,
    normalize_refs,
)

__all__ = [
    "BindResult",
    "EvidenceBindingStore",
    "CoverageLedger",
    "CoverageRecord",
    "EVIDENCE_ROLES",
    "TrafficRef",
    "normalize_refs",
]
