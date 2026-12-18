"""Research-only Evidence-Grounded Agent Context Interface (Task 7.6).

Builds EvidenceContextPacks from the Phase 7.5 Evidence Graph and optionally
invokes the existing FROZEN Base+LoRA checkpoint via a research-only path.

Does NOT modify default Model Chat or default Agent behavior.
Does NOT treat model output as confirmed vulnerabilities.
"""

from __future__ import annotations

__schema_version__ = "websec_evidence_context_v1.0.0"

from research.evidence_context_v1.pack import EvidenceContextPack
from research.evidence_context_v1.builder import EvidenceContextBuilder
from research.evidence_context_v1.selection import EvidenceSelector

__all__ = [
    "EvidenceContextPack",
    "EvidenceContextBuilder",
    "EvidenceSelector",
    "__schema_version__",
]
