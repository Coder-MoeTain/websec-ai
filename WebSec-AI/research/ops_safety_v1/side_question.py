"""Side-question board: suspend an intent to ask a human.

The agent can raise a question mid-run and mark the related intent as blocked
until an operator answers. This is a human-in-the-loop brake (ARTEX's
``sidequestion`` concept), independently implemented and MIT-licensed. It never
decides anything itself; it only records questions, their answers, and which
intents are waiting.
"""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class SideQuestion:
    qid: str
    intent_id: str
    question: str
    options: list[str] = field(default_factory=list)
    status: str = "pending"  # pending | answered | cancelled
    answer: str | None = None
    asked_at: float = field(default_factory=time.time)
    answered_at: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SideQuestionBoard:
    def __init__(self, root: str | os.PathLike[str] | None = None) -> None:
        self._root = Path(root) if root is not None else None
        self._lock = threading.Lock()
        self._q: dict[str, SideQuestion] = {}
        self._loaded = False

    # --- persistence (optional) ---
    def _file(self) -> Path | None:
        return (self._root / "side_questions.json") if self._root else None

    def _load(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        path = self._file()
        if not path or not path.is_file():
            return
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        for qid, rec in (payload or {}).items():
            if not isinstance(rec, dict):
                continue
            self._q[qid] = SideQuestion(
                qid=str(qid),
                intent_id=str(rec.get("intent_id", "")),
                question=str(rec.get("question", "")),
                options=list(rec.get("options") or []),
                status=str(rec.get("status", "pending")),
                answer=rec.get("answer"),
                asked_at=float(rec.get("asked_at") or 0.0),
                answered_at=rec.get("answered_at"),
            )

    def _save(self) -> None:
        path = self._file()
        if not path:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps({k: v.to_dict() for k, v in self._q.items()}, indent=2),
            encoding="utf-8",
        )
        tmp.replace(path)

    # --- API ---
    def ask(self, intent_id: str, question: str, *, options: list[str] | None = None) -> SideQuestion:
        if not str(intent_id).strip():
            raise ValueError("intent_id required")
        if not str(question).strip():
            raise ValueError("question required")
        rec = SideQuestion(
            qid=uuid.uuid4().hex,
            intent_id=str(intent_id),
            question=str(question),
            options=list(options or []),
        )
        with self._lock:
            self._load()
            self._q[rec.qid] = rec
            self._save()
        return rec

    def answer(self, qid: str, answer: str) -> SideQuestion:
        with self._lock:
            self._load()
            rec = self._q.get(qid)
            if rec is None:
                raise KeyError(qid)
            if rec.status != "pending":
                raise ValueError(f"question {qid} is {rec.status}, not pending")
            if rec.options and answer not in rec.options:
                raise ValueError(f"answer must be one of {rec.options}")
            rec.answer = answer
            rec.status = "answered"
            rec.answered_at = time.time()
            self._save()
            return rec

    def cancel(self, qid: str) -> SideQuestion:
        with self._lock:
            self._load()
            rec = self._q.get(qid)
            if rec is None:
                raise KeyError(qid)
            if rec.status == "pending":
                rec.status = "cancelled"
                self._save()
            return rec

    def get(self, qid: str) -> SideQuestion | None:
        with self._lock:
            self._load()
            return self._q.get(qid)

    def pending(self) -> list[SideQuestion]:
        with self._lock:
            self._load()
            return [r for r in self._q.values() if r.status == "pending"]

    def is_blocking(self, intent_id: str) -> bool:
        """True while any question for this intent is still pending."""
        with self._lock:
            self._load()
            return any(
                r.intent_id == intent_id and r.status == "pending" for r in self._q.values()
            )
