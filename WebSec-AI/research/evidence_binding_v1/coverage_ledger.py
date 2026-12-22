"""Asset test-coverage ledger.

Records which tool/intent touched which asset, so an assessment can answer
"what was actually tested, and what was not?" -- the asset-test-coverage idea
from ARTEX's exploration anchors, independently implemented. This supports
WebSec-AI's assessment-completeness claims without introducing any active
behaviour: it is an audit ledger over work that already happened.

Records are append-only and persisted as JSON lines under a research-only root.
"""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

_STATUSES = ("tested", "skipped", "blocked", "error", "not_applicable")


def _default_root() -> Path:
    override = os.environ.get("WEBSEC_COVERAGE_LEDGER_ROOT", "").strip()
    if override:
        return Path(override)
    from src.paths import DATASETS_DIR

    return DATASETS_DIR / "artifacts" / "coverage_ledger_v1"


@dataclass(frozen=True)
class CoverageRecord:
    asset_id: str
    tool: str
    status: str = "tested"
    intent_id: str | None = None
    execution_id: str | None = None
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class CoverageLedger:
    def __init__(self, root: str | os.PathLike[str] | None = None) -> None:
        self._root = Path(root) if root is not None else _default_root()
        self._lock = threading.Lock()
        self._records: list[CoverageRecord] = []
        self._loaded = False

    @property
    def _journal(self) -> Path:
        return self._root / "coverage.jsonl"

    def _load(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        path = self._journal
        if not path.is_file():
            return
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                d = json.loads(line)
                self._records.append(
                    CoverageRecord(
                        asset_id=str(d.get("asset_id")),
                        tool=str(d.get("tool")),
                        status=str(d.get("status") or "tested"),
                        intent_id=d.get("intent_id"),
                        execution_id=d.get("execution_id"),
                        ts=float(d.get("ts") or 0.0),
                    )
                )
        except (OSError, json.JSONDecodeError, ValueError):
            return

    def record(
        self,
        asset_id: str,
        tool: str,
        *,
        status: str = "tested",
        intent_id: str | None = None,
        execution_id: str | None = None,
    ) -> CoverageRecord:
        if not str(asset_id).strip():
            raise ValueError("asset_id required")
        if not str(tool).strip():
            raise ValueError("tool required")
        if status not in _STATUSES:
            raise ValueError(f"unknown status {status!r}; expected {_STATUSES}")
        rec = CoverageRecord(
            asset_id=str(asset_id),
            tool=str(tool),
            status=status,
            intent_id=intent_id,
            execution_id=execution_id,
        )
        with self._lock:
            self._load()
            self._records.append(rec)
            self._root.mkdir(parents=True, exist_ok=True)
            with self._journal.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(rec.to_dict()) + "\n")
        return rec

    def _all(self) -> list[CoverageRecord]:
        with self._lock:
            self._load()
            return list(self._records)

    def coverage_for(self, asset_id: str) -> dict[str, Any]:
        recs = [r for r in self._all() if r.asset_id == asset_id]
        tools = sorted({r.tool for r in recs})
        statuses = sorted({r.status for r in recs})
        tested = any(r.status == "tested" for r in recs)
        return {
            "asset_id": asset_id,
            "n_records": len(recs),
            "tools": tools,
            "statuses": statuses,
            "tested": tested,
        }

    def assets(self) -> list[str]:
        return sorted({r.asset_id for r in self._all()})

    def summary(self) -> dict[str, Any]:
        recs = self._all()
        assets = sorted({r.asset_id for r in recs})
        tested = sorted({r.asset_id for r in recs if r.status == "tested"})
        untested = [a for a in assets if a not in set(tested)]
        return {
            "n_assets": len(assets),
            "n_records": len(recs),
            "tested_assets": tested,
            "untested_assets": untested,
            "coverage_ratio": round(len(tested) / len(assets), 4) if assets else 0.0,
        }
