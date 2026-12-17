"""CVEfixes adapter.

The Zenodo database is large and is not downloaded. A local ``.jsonl`` sample
can be parsed. A SQLite file is rejected until a table-level reader is tested
against a real database, because guessing the schema would invent columns.
"""

from __future__ import annotations

from typing import Any

from src.dataset.sources.base import CollectionResult
from src.dataset.sources.candidates import inspect_candidate

name = "cvefixes"


def download(config: dict[str, Any]) -> CollectionResult:
    return inspect_candidate(name, (config.get("candidates") or {}).get(name, {}).get("local_path"))


def parse(config: dict[str, Any]) -> CollectionResult:
    return download(config)


def normalize(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return records


def validate(records: list[dict[str, Any]]) -> CollectionResult:
    return CollectionResult(name=name, status="ok", records=records)
