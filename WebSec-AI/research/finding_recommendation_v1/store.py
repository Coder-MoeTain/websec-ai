"""In-memory recommendation + activity event store (not sealed pilot data)."""

from __future__ import annotations

import threading
from typing import Any

from research.phase8_command_center_v1.activity_telemetry_v2 import make_activity_event


class RecommendationStore:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._recs: dict[str, dict[str, Any]] = {}
        self._activity: list[dict[str, Any]] = []
        self._seq = 0

    def clear(self) -> None:
        with self._lock:
            self._recs.clear()
            self._activity.clear()
            self._seq = 0

    def put(self, rec: dict[str, Any]) -> None:
        with self._lock:
            rid = str(rec.get("recommendation_id") or "")
            if not rid:
                raise ValueError("missing_recommendation_id")
            self._recs[rid] = rec

    def get(self, recommendation_id: str) -> dict[str, Any] | None:
        with self._lock:
            return self._recs.get(recommendation_id)

    def by_finding(self, finding_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return [r for r in self._recs.values() if r.get("finding_id") == finding_id]

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._recs.values())

    def append_activity(
        self,
        *,
        category: str,
        summary: str,
        component: str = "finding_recommendation_v1",
        component_class: str = "MODEL",
        outcome: str = "INFO",
        tool_name: str | None = None,
        details: dict[str, Any] | None = None,
        links: dict[str, Any] | None = None,
        parent_event_id: str | None = None,
        session_id: str = "sess_finding_recommendation_89b",
    ) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            event_id = f"act_rec_{self._seq:04d}"
            ev = make_activity_event(
                event_id=event_id,
                category=category,
                session_id=session_id,
                component=component,
                component_class=component_class,
                summary=summary,
                seq=self._seq,
                outcome=outcome,
                parent_event_id=parent_event_id,
                tool_name=tool_name,
                selection_kind="recommendation",
                details=details or {},
                source_artifact="finding_recommendation_v1/store",
                record_kind="RECORDED",
                source_record_id=event_id,
                links=links,
                stamp_now=True,
                read_only=False,
            )
            self._activity.append(ev)
            return ev

    def activity_events(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._activity)


STORE = RecommendationStore()
