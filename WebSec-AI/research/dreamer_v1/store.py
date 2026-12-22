"""Separate, display-only store for Dreamer fact candidates.

The store is deliberately isolated from the task/evidence graph. The module also
exposes ``planner_context_contribution`` which ALWAYS returns an empty tuple --
a structural guarantee that nothing here can leak into planner context.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

STATUS_CANDIDATE = "candidate"
STATUS_STALE = "stale"
STATUS_DISCARDED = "discarded"
_VALID_STATUS = {STATUS_CANDIDATE, STATUS_STALE, STATUS_DISCARDED}


def _default_root() -> Path:
    from src.paths import DATASETS_DIR

    return DATASETS_DIR / "artifacts" / "dreamer_v1"


@dataclass(frozen=True)
class FactCandidate:
    cid: str
    text: str  # already-redacted excerpt/summary
    source_task: str
    source_records: tuple[str, ...]
    created_at: float
    status: str = STATUS_CANDIDATE

    def to_dict(self) -> dict[str, Any]:
        return {
            "cid": self.cid,
            "text": self.text,
            "source_task": self.source_task,
            "source_records": list(self.source_records),
            "created_at": self.created_at,
            "status": self.status,
        }

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "FactCandidate":
        return FactCandidate(
            cid=str(d["cid"]),
            text=str(d["text"]),
            source_task=str(d.get("source_task", "")),
            source_records=tuple(d.get("source_records", []) or []),
            created_at=float(d.get("created_at", 0.0)),
            status=str(d.get("status", STATUS_CANDIDATE)),
        )


def _cid(source_task: str, text: str, records: tuple[str, ...]) -> str:
    h = hashlib.sha256(("|".join([source_task, text, *records])).encode("utf-8")).hexdigest()
    return h[:16]


class DreamerStore:
    def __init__(self, root: str | os.PathLike[str] | None = None) -> None:
        self._root = Path(root) if root is not None else None
        self._items: dict[str, FactCandidate] = {}
        self._load()

    @property
    def _file(self) -> Path | None:
        return (self._root / "candidates.json") if self._root else None

    def _load(self) -> None:
        f = self._file
        if f and f.is_file():
            for raw in json.loads(f.read_text(encoding="utf-8")):
                fc = FactCandidate.from_dict(raw)
                self._items[fc.cid] = fc

    def _save(self) -> None:
        f = self._file
        if not f:
            return
        self._root.mkdir(parents=True, exist_ok=True)  # type: ignore[union-attr]
        f.write_text(
            json.dumps([fc.to_dict() for fc in self._items.values()], indent=2),
            encoding="utf-8",
        )

    def add_candidate(self, text: str, *, source_task: str, source_records: list[str]) -> FactCandidate:
        records = tuple(source_records or [])
        cid = _cid(source_task, text, records)
        if cid in self._items:
            # Idempotent: retried inputs keep their first source snapshot.
            return self._items[cid]
        fc = FactCandidate(
            cid=cid,
            text=text,
            source_task=source_task,
            source_records=records,
            created_at=time.time(),
        )
        self._items[cid] = fc
        self._save()
        return fc

    def list_candidates(self, *, include_discarded: bool = False) -> list[FactCandidate]:
        """Read-only view for the display surface."""
        return [
            fc
            for fc in self._items.values()
            if include_discarded or fc.status != STATUS_DISCARDED
        ]

    def _set_status(self, cid: str, status: str) -> FactCandidate:
        if status not in _VALID_STATUS:
            raise ValueError(f"invalid status: {status}")
        fc = self._items.get(cid)
        if fc is None:
            raise KeyError(cid)
        updated = FactCandidate(
            cid=fc.cid, text=fc.text, source_task=fc.source_task,
            source_records=fc.source_records, created_at=fc.created_at, status=status,
        )
        self._items[cid] = updated
        self._save()
        return updated

    def discard(self, cid: str) -> FactCandidate:
        return self._set_status(cid, STATUS_DISCARDED)

    def mark_stale(self, cid: str) -> FactCandidate:
        return self._set_status(cid, STATUS_STALE)


def planner_context_contribution(*_args: Any, **_kwargs: Any) -> tuple:
    """Dreamer never contributes to planner context. Always empty, by design."""
    return ()
