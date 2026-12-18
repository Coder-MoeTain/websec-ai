"""Deterministic stable IDs for Evidence Graph entities and relationships."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def stable_id(prefix: str, *parts: Any, digest_len: int = 16) -> str:
    """Return `{prefix}_{hex}` from canonical parts (stable across rebuilds)."""
    payload = _canonical(list(parts))
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:digest_len]
    return f"{prefix}_{digest}"


def evidence_fingerprint(text: str | bytes) -> str:
    if isinstance(text, bytes):
        data = text
    else:
        data = text.encode("utf-8", errors="replace")
    return hashlib.sha256(data).hexdigest()
