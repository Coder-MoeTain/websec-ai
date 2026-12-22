"""Versioned binding of traffic evidence to findings.

Each finding has an ordered list of ``TrafficRef`` and a monotonically
increasing ``evidence_version``. Writes use optimistic concurrency: a caller
that passes ``expected_version`` which no longer matches the stored version is
rejected with ``stale_version`` and must re-read and retry. This mirrors
ARTEX's evidence-version rule ("if the evidence changes while generating, writes
of the old version are rejected") and keeps reports pinned to the exact evidence
they were written against.

Storage is a JSON file per finding under a research-only root. Nothing here
captures traffic or marks a finding confirmed.
"""

from __future__ import annotations

import json
import os
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from research.evidence_binding_v1.traffic_roles import TrafficRef, normalize_refs

_SAFE_ID = re.compile(r"[^A-Za-z0-9._-]+")


def _default_root() -> Path:
    override = os.environ.get("WEBSEC_EVIDENCE_BINDING_ROOT", "").strip()
    if override:
        return Path(override)
    from src.paths import DATASETS_DIR

    return DATASETS_DIR / "artifacts" / "evidence_binding_v1"


def _assert_not_sealed(path: Path) -> None:
    try:
        from src.paths import DATASETS_DIR, ROOT

        denied = [DATASETS_DIR / "evaluation", ROOT / "datasets" / "evaluation"]
    except Exception:
        return
    resolved = path.resolve()
    for d in denied:
        try:
            dr = d.resolve()
        except OSError:
            continue
        if resolved == dr or dr in resolved.parents:
            raise ValueError(f"evidence_binding refuses sealed/eval path: {resolved}")


@dataclass(frozen=True)
class BindResult:
    ok: bool
    finding_id: str
    evidence_version: int
    refs: tuple[TrafficRef, ...] = field(default_factory=tuple)
    reason: str = "ok"
    added: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "finding_id": self.finding_id,
            "evidence_version": self.evidence_version,
            "refs": [r.to_dict() for r in self.refs],
            "reason": self.reason,
            "added": self.added,
        }


class EvidenceBindingStore:
    def __init__(self, root: str | os.PathLike[str] | None = None) -> None:
        self._root = Path(root) if root is not None else _default_root()
        _assert_not_sealed(self._root)
        self._lock = threading.Lock()

    def _path(self, finding_id: str) -> Path:
        safe = _SAFE_ID.sub("_", str(finding_id).strip()) or "unknown"
        return self._root / f"{safe}.json"

    def _load(self, finding_id: str) -> dict[str, Any]:
        path = self._path(finding_id)
        if not path.is_file():
            return {"finding_id": finding_id, "evidence_version": 0, "refs": []}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"finding_id": finding_id, "evidence_version": 0, "refs": []}
        return data

    def _save(self, finding_id: str, data: dict[str, Any]) -> None:
        self._root.mkdir(parents=True, exist_ok=True)
        path = self._path(finding_id)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, sort_keys=False), encoding="utf-8")
        tmp.replace(path)

    def get(self, finding_id: str) -> BindResult:
        with self._lock:
            data = self._load(finding_id)
        refs = tuple(normalize_refs(data.get("refs", [])))
        return BindResult(
            ok=True,
            finding_id=finding_id,
            evidence_version=int(data.get("evidence_version", 0)),
            refs=refs,
            reason="read",
        )

    def bind(
        self,
        finding_id: str,
        refs: Iterable[Any],
        *,
        expected_version: int | None = None,
    ) -> BindResult:
        """Append evidence refs and bump the version (optimistic concurrency).

        ``expected_version`` -- if given and it does not equal the current
        stored version, the write is rejected as ``stale_version`` and nothing
        changes. Pass the version you last read.
        """
        incoming = normalize_refs(refs)
        with self._lock:
            data = self._load(finding_id)
            current = int(data.get("evidence_version", 0))
            if expected_version is not None and expected_version != current:
                existing = tuple(normalize_refs(data.get("refs", [])))
                return BindResult(
                    ok=False,
                    finding_id=finding_id,
                    evidence_version=current,
                    refs=existing,
                    reason="stale_version",
                )
            merged = normalize_refs(list(data.get("refs", [])) + [r.to_dict() for r in incoming])
            added = len(merged) - len(normalize_refs(data.get("refs", [])))
            if added == 0 and current > 0:
                # Re-submitting the same snapshots adds no binding and does not
                # bump the version (idempotent append).
                return BindResult(
                    ok=True,
                    finding_id=finding_id,
                    evidence_version=current,
                    refs=tuple(merged),
                    reason="no_change",
                    added=0,
                )
            new_version = current + 1
            data = {
                "finding_id": finding_id,
                "evidence_version": new_version,
                "refs": [r.to_dict() for r in merged],
            }
            self._save(finding_id, data)
            return BindResult(
                ok=True,
                finding_id=finding_id,
                evidence_version=new_version,
                refs=tuple(merged),
                reason="bound",
                added=added,
            )

    def unbind(self, finding_id: str, traffic_id: str, *, role: str | None = None) -> BindResult:
        with self._lock:
            data = self._load(finding_id)
            current = int(data.get("evidence_version", 0))
            existing = normalize_refs(data.get("refs", []))
            kept = [
                r
                for r in existing
                if not (r.traffic_id == traffic_id and (role is None or r.role == role))
            ]
            if len(kept) == len(existing):
                return BindResult(True, finding_id, current, tuple(existing), reason="not_found")
            new_version = current + 1
            self._save(
                finding_id,
                {"finding_id": finding_id, "evidence_version": new_version,
                 "refs": [r.to_dict() for r in kept]},
            )
            return BindResult(True, finding_id, new_version, tuple(kept), reason="unbound")
