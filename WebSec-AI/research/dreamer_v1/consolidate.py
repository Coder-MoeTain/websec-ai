"""Tool-free reflection over closed task records -> redacted fact candidates.

Deterministic and dependency-free. It summarizes what closed records already
show (no model call, no network, no tools), redacts the excerpt, applies a
per-run budget, and writes only to the Dreamer display store. It never returns
anything into planner context.
"""

from __future__ import annotations

import os
from typing import Any

from research.console_hardening_v1.redaction import redact_secrets
from research.dreamer_v1.store import DreamerStore, FactCandidate

_ENABLE_VAR = "WEBSEC_DREAMER"
_DEFAULT_BUDGET = 8
_MAX_EXCERPT = 280


def dreamer_enabled() -> bool:
    return os.environ.get(_ENABLE_VAR, "").strip().lower() in {"1", "true", "yes", "on"}


def _excerpt(record: dict[str, Any]) -> str:
    # Prefer an explicit summary field; else a short, redacted join of values.
    text = record.get("summary") or record.get("note") or record.get("text") or ""
    if not text:
        parts = [f"{k}={record[k]}" for k in sorted(record) if k not in {"id", "task"}]
        text = "; ".join(parts)
    text = str(text).strip()
    if len(text) > _MAX_EXCERPT:
        text = text[: _MAX_EXCERPT - 1].rstrip() + "\u2026"
    return str(redact_secrets(text))


def consolidate(
    task_id: str,
    records: list[dict[str, Any]],
    *,
    store: DreamerStore | None = None,
    budget: int = _DEFAULT_BUDGET,
    enabled: bool | None = None,
) -> list[FactCandidate]:
    """Reflect over closed ``records`` and store up to ``budget`` candidates.

    Returns the candidates written to the display store. Returns ``[]`` when
    Dreamer is disabled -- it is off by default.
    """
    active = dreamer_enabled() if enabled is None else enabled
    if not active:
        return []
    store = store if store is not None else DreamerStore()
    budget = max(0, int(budget))
    out: list[FactCandidate] = []
    for record in records:
        if len(out) >= budget:
            break
        excerpt = _excerpt(record)
        if not excerpt:
            continue
        rec_id = str(record.get("id") or "")
        fc = store.add_candidate(
            excerpt,
            source_task=task_id,
            source_records=[rec_id] if rec_id else [],
        )
        out.append(fc)
    return out
