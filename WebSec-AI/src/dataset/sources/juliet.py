"""Juliet adapter.

Parsing stays in ``nist_sard.collect_juliet_zip``. This module is the v2
entry point and does not contain a second extractor.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from src.dataset.sources.base import CollectionResult
from src.dataset.sources.nist_sard import collect_juliet_zip

name = "juliet"


def download(config: dict[str, Any]) -> CollectionResult:
    return CollectionResult(
        name=name,
        status="not_requested",
        provenance={"note": "Juliet is parsed from the local archive by the existing collector."},
    )


def parse(config: dict[str, Any]) -> CollectionResult:
    archive = Path(config["archive"])
    limit = int(config.get("max_files_per_cwe", 25))
    records, summary = collect_juliet_zip(archive, limit)
    return CollectionResult(name=name, status="ok", records=records, provenance=summary)


def normalize(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return records


def validate(records: list[dict[str, Any]]) -> CollectionResult:
    invalid = [record["sample_id"] for record in records if not record.get("source_code")]
    if invalid:
        return CollectionResult(name=name, status="failed", records=records, error=f"empty source code: {invalid[:5]}")
    return CollectionResult(name=name, status="ok", records=records)
