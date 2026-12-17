"""Common collector interface.

A collector that cannot read its input raises ``UnsupportedSourceFormat``.
An empty result is not substituted for a failed read.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol


class UnsupportedSourceFormat(ValueError):
    """The file exists, but this collector cannot parse it."""


@dataclass
class CollectionResult:
    name: str
    status: str
    records: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None
    provenance: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        payload = {
            "name": self.name,
            "status": self.status,
            "records": len(self.records),
            "error": self.error,
            "provenance": self.provenance,
        }
        return payload


class SourceAdapter(Protocol):
    name: str

    def download(self, config: dict[str, Any]) -> CollectionResult:
        """Retrieve the source or record why it was not retrieved."""

    def parse(self, config: dict[str, Any]) -> CollectionResult:
        """Parse a local file. Unsupported contents must raise."""

    def normalize(self, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Return records in the collector's normal form."""

    def validate(self, records: list[dict[str, Any]]) -> CollectionResult:
        """Check records. Invalid rows stay listed in the result."""


def require_local_file(path: Path | None, name: str) -> Path:
    if path is None or not path.is_file():
        raise FileNotFoundError(f"{name} has no local dataset file to parse")
    return path
