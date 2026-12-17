"""Semgrep adapter.

Rule-test annotations remain unverified. This module does not promote them
to independent ground truth.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from src.dataset.sources.base import CollectionResult
from src.dataset.sources.semgrep_rules import collect_rules

name = "semgrep"


def download(config: dict[str, Any]) -> CollectionResult:
    return CollectionResult(name=name, status="not_requested", provenance={"note": "Uses the local Semgrep rules checkout."})


def parse(config: dict[str, Any]) -> CollectionResult:
    records, summary = collect_rules(
        Path(config["root"]),
        config.get("commit"),
        include_in_supervised=False,
        max_samples=int(config.get("max_samples", 300)),
    )
    summary["ground_truth"] = False
    return CollectionResult(name=name, status="ok", records=records, provenance=summary)


def normalize(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    for record in records:
        record["validation"]["status"] = "unverified"
        record["supervision_eligible"] = False
    return records


def validate(records: list[dict[str, Any]]) -> CollectionResult:
    promoted = [record["sample_id"] for record in records if record.get("supervision_eligible")]
    if promoted:
        return CollectionResult(name=name, status="failed", error="Semgrep records were marked supervised", records=records)
    return CollectionResult(name=name, status="ok", records=records)
