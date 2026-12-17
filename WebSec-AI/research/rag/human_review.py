"""Human-review queue for gated / uncertain RAG answers (append-only JSONL)."""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_QUEUE = ROOT / "logs" / "rag_human_review.jsonl"
_lock = threading.Lock()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def enqueue_review(
    *,
    query: str,
    response: dict[str, Any],
    reason: str,
    requested_by: str = "system",
    queue_path: Path | str | None = None,
) -> dict[str, Any]:
    path = Path(queue_path) if queue_path else DEFAULT_QUEUE
    path.parent.mkdir(parents=True, exist_ok=True)
    item = {
        "review_id": uuid.uuid4().hex,
        "created_at_utc": utc_now(),
        "status": "pending",
        "reason": reason,
        "requested_by": requested_by,
        "query": (query or "")[:2000],
        "verification_status": response.get("verification_status"),
        "answer_preview": (response.get("answer") or "")[:800],
        "source_references": response.get("source_references") or [],
        "uncertainty": response.get("uncertainty") or [],
        "safety": response.get("safety") or {},
        "resolution": None,
        "resolved_at_utc": None,
        "resolver": None,
    }
    with _lock:
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(item, ensure_ascii=False) + "\n")
    return item


def list_reviews(
    *,
    status: str | None = "pending",
    limit: int = 100,
    queue_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    path = Path(queue_path) if queue_path else DEFAULT_QUEUE
    if not path.exists():
        return []
    items: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            row = json.loads(line)
            if status and row.get("status") != status:
                continue
            items.append(row)
    return items[-limit:]


def resolve_review(
    review_id: str,
    *,
    resolution: str,
    resolver: str,
    status: str = "resolved",
    queue_path: Path | str | None = None,
) -> dict[str, Any] | None:
    """Rewrite queue file with updated status (small queues only)."""
    path = Path(queue_path) if queue_path else DEFAULT_QUEUE
    if not path.exists():
        return None
    rows: list[dict[str, Any]] = []
    found: dict[str, Any] | None = None
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            row = json.loads(line)
            if row.get("review_id") == review_id:
                row["status"] = status
                row["resolution"] = resolution
                row["resolver"] = resolver
                row["resolved_at_utc"] = utc_now()
                found = row
            rows.append(row)
    if found is None:
        return None
    with _lock:
        with path.open("w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    return found
