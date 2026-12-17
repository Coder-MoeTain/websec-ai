"""Load the ten-CWE taxonomy from ``configs/taxonomy.yaml``."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from src.constants import CWE_NAMES
from src.paths import ROOT

TAXONOMY_PATH = ROOT / "configs" / "taxonomy.yaml"
REQUIRED_KEYS = (
    "definition",
    "detection_characteristics",
    "required_context",
    "sources",
    "sinks",
    "secure_patterns",
    "false_positive_scenarios",
    "validation_strategy",
)


@lru_cache(maxsize=1)
def load_taxonomy(path: str | None = None) -> dict[str, Any]:
    taxonomy_path = Path(path) if path else TAXONOMY_PATH
    document = yaml.safe_load(taxonomy_path.read_text(encoding="utf-8"))
    categories = document.get("categories") or {}
    missing = [cwe_id for cwe_id in CWE_NAMES if cwe_id not in categories]
    if missing:
        raise ValueError(f"Taxonomy is missing {missing}")
    for cwe_id, entry in categories.items():
        absent = [key for key in REQUIRED_KEYS if key not in entry]
        if absent:
            raise ValueError(f"{cwe_id} is missing {absent}")
    document["child_to_parent"] = _child_index(document.get("child_relationships") or {})
    return document


def canonicalize_cwe(cwe_id: str, taxonomy: dict[str, Any] | None = None) -> str | None:
    """Map a documented child CWE onto a target category.

    An unknown id returns None. It is not assigned to a nearby category.
    """
    taxonomy = taxonomy or load_taxonomy()
    if cwe_id in taxonomy["categories"]:
        return cwe_id
    return taxonomy["child_to_parent"].get(cwe_id)


def _child_index(relationships: dict[str, list[str]]) -> dict[str, str]:
    index: dict[str, str] = {}
    for parent, children in relationships.items():
        for child in children:
            if child in index and index[child] != parent:
                raise ValueError(f"{child} is mapped to both {index[child]} and {parent}")
            index[child] = parent
    return index
