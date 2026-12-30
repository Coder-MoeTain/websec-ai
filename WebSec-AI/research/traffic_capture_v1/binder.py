"""Bind recorded traffic to findings via the C2 evidence-binding store."""

from __future__ import annotations

import os
from typing import Any

from research.evidence_binding_v1.binding_store import EvidenceBindingStore
from research.evidence_binding_v1.traffic_roles import TrafficRef


class TrafficEvidenceBinder:
    def __init__(self, binding_root: str | os.PathLike[str] | None = None) -> None:
        self._store = EvidenceBindingStore(root=binding_root)

    def bind(
        self,
        finding_id: str,
        traffic_id: str,
        *,
        role: str = "supporting",
        note: str = "",
        expected_version: int | None = None,
    ) -> dict[str, Any]:
        ref = TrafficRef(traffic_id=traffic_id, role=role, note=note)
        result = self._store.bind(finding_id, [ref], expected_version=expected_version)
        return result.to_dict()

    def get(self, finding_id: str) -> dict[str, Any]:
        return self._store.get(finding_id).to_dict()
