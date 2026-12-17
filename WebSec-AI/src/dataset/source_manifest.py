"""Persist the source manifest for a collection run."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from src.constants import DATASET_NAME, DATASET_VERSION
from src.io_utils import write_json
from src.paths import DATA_DIR


def write_source_manifest(sources: list[dict[str, Any]]) -> None:
    payload = {
        "dataset": DATASET_NAME,
        "version": DATASET_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sources": sources,
    }
    write_json(DATA_DIR / "source_manifest.json", payload)
