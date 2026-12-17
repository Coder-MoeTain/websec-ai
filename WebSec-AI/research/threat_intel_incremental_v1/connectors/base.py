"""Connector interface for threat intelligence sources."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ConnectorFetchResult:
    source: str
    ok: bool
    records: list[dict[str, Any]] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)
    retrieval_timestamp_utc: str = ""
    live_network_used: bool = False
    request_count: int = 0
    notes: str = ""


class ThreatIntelConnector(ABC):
    name: str

    @abstractmethod
    def fetch(
        self,
        *,
        cve_ids: list[str] | None = None,
        since_modified: str | None = None,
        max_results: int = 50,
        use_live_network: bool = False,
        fixtures: dict[str, Any] | None = None,
    ) -> ConnectorFetchResult:
        """Fetch raw source records. Prefer fixtures/mocks unless use_live_network."""
