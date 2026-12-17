"""Restricted access to sealed independent evaluation gold."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from research.datasets.answer_quality_v3.paths import EVAL_REPORTS, EVAL_SEALED_GOLD
from research.datasets.io_utils import iter_jsonl


class SealedAccessError(RuntimeError):
    pass


def _audit(event: dict[str, Any]) -> None:
    EVAL_REPORTS.mkdir(parents=True, exist_ok=True)
    path = EVAL_REPORTS / "sealed_access_audit.jsonl"
    event = {**event, "timestamp_utc": datetime.now(timezone.utc).isoformat()}
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, ensure_ascii=False) + "\n")


def assert_not_training_context(caller: str) -> None:
    banned = ("build_training", "train", "sft", "finetune", "lora")
    low = (caller or "").lower()
    if any(b in low for b in banned):
        raise SealedAccessError(f"Sealed gold access denied for training-related caller: {caller}")


def load_sealed_gold(*, caller: str, reason: str, allow_training: bool = False) -> list[dict[str, Any]]:
    """Load sealed gold with audit. Training callers are rejected unless allow_training (never set by train builders)."""
    if not allow_training:
        assert_not_training_context(caller)
    rows: list[dict[str, Any]] = []
    if EVAL_SEALED_GOLD.is_dir():
        for path in sorted(EVAL_SEALED_GOLD.glob("*.jsonl")):
            rows.extend(iter_jsonl(path))
    _audit(
        {
            "event": "load_sealed_gold",
            "caller": caller,
            "reason": reason,
            "n_records": len(rows),
            "allow_training": allow_training,
        }
    )
    return rows


def iter_sealed_cases_questions_only() -> Iterator[dict[str, Any]]:
    """Safe for contamination checks: cases without gold answers."""
    from research.datasets.answer_quality_v3.paths import EVAL_SEALED_CASES
    from research.datasets.io_utils import iter_jsonl as _iter

    if not EVAL_SEALED_CASES.is_dir():
        return
    for path in sorted(EVAL_SEALED_CASES.glob("*.jsonl")):
        yield from _iter(path)
