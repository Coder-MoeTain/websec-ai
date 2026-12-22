"""Append-only, evidence-gated lesson ledger.

Admission rule (enforced): a lesson exists only when it carries a cue, an
action, and at least one evidence row. Lessons are deterministic records of what
a closed task proved; nothing here calls a model.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Lesson:
    lid: str
    cue: str
    action: str
    evidence: tuple[str, ...]
    source_task: str = ""
    created_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "lid": self.lid,
            "cue": self.cue,
            "action": self.action,
            "evidence": list(self.evidence),
            "source_task": self.source_task,
            "created_at": self.created_at,
        }

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "Lesson":
        return Lesson(
            lid=str(d["lid"]),
            cue=str(d["cue"]),
            action=str(d["action"]),
            evidence=tuple(d.get("evidence", []) or []),
            source_task=str(d.get("source_task", "")),
            created_at=float(d.get("created_at", 0.0)),
        )


def _lid(cue: str, action: str, evidence: tuple[str, ...]) -> str:
    return hashlib.sha256(("|".join([cue, action, *evidence])).encode("utf-8")).hexdigest()[:16]


class LessonLedger:
    def __init__(self, root: str | os.PathLike[str] | None = None) -> None:
        self._root = Path(root) if root is not None else None
        self._items: dict[str, Lesson] = {}
        self._load()

    @property
    def _journal(self) -> Path | None:
        return (self._root / "lessons.jsonl") if self._root else None

    def _load(self) -> None:
        j = self._journal
        if not (j and j.is_file()):
            return
        for line in j.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                lesson = Lesson.from_dict(json.loads(line))
                self._items[lesson.lid] = lesson

    def _append(self, lesson: Lesson) -> None:
        j = self._journal
        if not j:
            return
        self._root.mkdir(parents=True, exist_ok=True)  # type: ignore[union-attr]
        with j.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(lesson.to_dict()) + "\n")

    def add_lesson(self, cue: str, action: str, evidence: list[str], *, source_task: str = "") -> Lesson:
        cue = (cue or "").strip()
        action = (action or "").strip()
        rows = tuple(e for e in (evidence or []) if str(e).strip())
        # Admission rule: cue + action + >= 1 evidence row.
        if not cue:
            raise ValueError("lesson requires a non-empty cue")
        if not action:
            raise ValueError("lesson requires a non-empty action")
        if not rows:
            raise ValueError("lesson requires at least one evidence row")
        lid = _lid(cue, action, rows)
        if lid in self._items:
            return self._items[lid]  # idempotent
        lesson = Lesson(lid=lid, cue=cue, action=action, evidence=rows,
                        source_task=source_task, created_at=time.time())
        self._items[lid] = lesson
        self._append(lesson)
        return lesson

    def all(self) -> list[Lesson]:
        return list(self._items.values())

    def select(self, context: str, *, limit: int = 5) -> list[Lesson]:
        """Deterministic selection: lessons whose cue appears in the context."""
        ctx = (context or "").lower()
        hits = [les for les in self._items.values() if les.cue.lower() in ctx]
        hits.sort(key=lambda l: (l.created_at, l.lid))
        return hits[: max(0, int(limit))]
