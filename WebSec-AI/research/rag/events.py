"""Append-only logging for retrieval and verification events (no secrets)."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_LOG = ROOT / "logs" / "rag_v1_events.jsonl"

_lock = threading.Lock()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def log_event(
    event_type: str,
    payload: dict[str, Any],
    *,
    log_path: Path | str | None = None,
) -> None:
    path = Path(log_path) if log_path else DEFAULT_LOG
    path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "timestamp_utc": utc_now(),
        "event_type": event_type,
        **{k: v for k, v in payload.items() if k not in {"completion_full", "raw_docs"}},
    }
    # Hard caps to avoid logging model dumps / PII-ish blobs
    if "query" in record and isinstance(record["query"], str):
        record["query"] = record["query"][:500]
    if "answer_preview" in record and isinstance(record["answer_preview"], str):
        record["answer_preview"] = record["answer_preview"][:400]
    line = json.dumps(record, ensure_ascii=False, default=str)
    with _lock:
        with path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
