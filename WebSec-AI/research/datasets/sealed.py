"""Load sealed evaluation IDs that must never enter train/dev."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from research.datasets.paths import (
    CAPABILITY_BASELINE,
    CLAIM_V2,
    GENERAL_V1,
    RETRIEVAL_EVAL,
    TESTING,
)


def _load_jsonl_ids(path: Path, key: str = "example_id") -> set[str]:
    ids: set[str] = set()
    if not path.is_file():
        return ids
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            row = json.loads(line)
            val = row.get(key) or row.get("case_id") or row.get("id")
            if val:
                ids.add(str(val))
    return ids


def load_sealed_blocklist() -> dict[str, Any]:
    heldout_path = RETRIEVAL_EVAL / "heldout_case_ids.json"
    heldout_ids: set[str] = set()
    if heldout_path.is_file():
        meta = json.loads(heldout_path.read_text(encoding="utf-8"))
        heldout_ids = {str(x) for x in (meta.get("example_ids") or [])}

    sources = {
        "rag_heldout": heldout_ids,
        "knowledge_test": _load_jsonl_ids(TESTING / "test.jsonl"),
        "expansion_test": _load_jsonl_ids(GENERAL_V1 / "splits" / "test.jsonl"),
        "claim_v2_test": _load_jsonl_ids(CLAIM_V2 / "splits" / "test.jsonl"),
        "capability_baseline": _load_jsonl_ids(CAPABILITY_BASELINE / "cases.jsonl", key="case_id"),
        "rag_dev_cases": _load_jsonl_ids(RETRIEVAL_EVAL / "dev_cases.jsonl", key="case_id"),
        "agent_e2e": _load_jsonl_ids(RETRIEVAL_EVAL / "agent_e2e_cases.jsonl", key="case_id"),
    }
    union: set[str] = set()
    for ids in sources.values():
        union |= ids
    return {
        "n_total": len(union),
        "by_source": {k: len(v) for k, v in sources.items()},
        "ids": sorted(union),
        "id_set": union,
    }


def is_sealed(example_id: str, blocklist: dict[str, Any] | None = None) -> bool:
    bl = blocklist or load_sealed_blocklist()
    return str(example_id) in bl["id_set"]
