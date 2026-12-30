"""Lab-only, redacted traffic recorder. Passive: ingests, never requests."""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from research.console_hardening_v1.redaction import redact_mapping, redact_secrets
from research.hardening_v1.target_gate import pin_and_check


class TrafficScopeError(RuntimeError):
    """Raised when an exchange's URL is outside the designated lab."""


def _default_root() -> Path:
    from src.paths import DATASETS_DIR

    return DATASETS_DIR / "artifacts" / "traffic_capture_v1"


@dataclass(frozen=True)
class TrafficRecord:
    tid: str
    method: str
    url: str
    status: int
    request_headers: dict[str, Any]
    response_headers: dict[str, Any]
    request_body: str
    response_body: str
    captured_at: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "tid": self.tid,
            "method": self.method,
            "url": self.url,
            "status": self.status,
            "request_headers": self.request_headers,
            "response_headers": self.response_headers,
            "request_body": self.request_body,
            "response_body": self.response_body,
            "captured_at": self.captured_at,
        }


def _tid(method: str, url: str, when: float) -> str:
    return hashlib.sha256(f"{method}|{url}|{when}".encode("utf-8")).hexdigest()[:16]


class TrafficRecorder:
    def __init__(self, root: str | os.PathLike[str] | None = None) -> None:
        self._root = Path(root) if root is not None else None
        self._items: dict[str, TrafficRecord] = {}
        self._load()

    @property
    def _file(self) -> Path | None:
        return (self._root / "traffic.json") if self._root else None

    def _load(self) -> None:
        f = self._file
        if f and f.is_file():
            for raw in json.loads(f.read_text(encoding="utf-8")):
                rec = TrafficRecord(**raw)
                self._items[rec.tid] = rec

    def _save(self) -> None:
        f = self._file
        if not f:
            return
        self._root.mkdir(parents=True, exist_ok=True)  # type: ignore[union-attr]
        f.write_text(json.dumps([r.to_dict() for r in self._items.values()], indent=2), encoding="utf-8")

    def record(self, exchange: dict[str, Any]) -> TrafficRecord:
        url = str(exchange.get("url") or "")
        pin = pin_and_check(url)
        if not pin.ok:
            raise TrafficScopeError(f"refusing to record off-lab traffic: {url} ({pin.reason})")
        when = time.time()
        rec = TrafficRecord(
            tid=_tid(str(exchange.get("method", "GET")), url, when),
            method=str(exchange.get("method", "GET")).upper(),
            url=url,
            status=int(exchange.get("status", 0) or 0),
            request_headers=redact_mapping(dict(exchange.get("request_headers") or {})),
            response_headers=redact_mapping(dict(exchange.get("response_headers") or {})),
            request_body=str(redact_secrets(str(exchange.get("request_body") or ""))),
            response_body=str(redact_secrets(str(exchange.get("response_body") or ""))),
            captured_at=when,
        )
        self._items[rec.tid] = rec
        self._save()
        return rec

    def get(self, tid: str) -> TrafficRecord | None:
        return self._items.get(tid)

    def all(self) -> list[TrafficRecord]:
        return list(self._items.values())
