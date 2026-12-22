"""Dreamer: off by default, separate store, redacted, budgeted, never in planner."""

from __future__ import annotations

from research.dreamer_v1 import (
    DreamerStore,
    consolidate,
    dreamer_enabled,
    planner_context_contribution,
)
from research.dreamer_v1.store import STATUS_DISCARDED


def _records(n: int = 5) -> list[dict]:
    return [{"id": f"r{i}", "summary": f"finding {i} on /item/{i}"} for i in range(n)]


def test_off_by_default(monkeypatch) -> None:
    monkeypatch.delenv("WEBSEC_DREAMER", raising=False)
    assert dreamer_enabled() is False
    assert consolidate("t1", _records()) == []  # produces nothing when off


def test_planner_contribution_always_empty() -> None:
    # The structural safety guarantee: Dreamer never feeds planner context.
    assert planner_context_contribution() == ()
    assert planner_context_contribution("anything", foo=1) == ()


def test_candidates_stored_separately(tmp_path) -> None:
    store = DreamerStore(root=tmp_path)
    out = consolidate("t1", _records(3), store=store, enabled=True)
    assert len(out) == 3
    # A fresh store at the same root sees the persisted candidates (its own file).
    reopened = DreamerStore(root=tmp_path)
    assert len(reopened.list_candidates()) == 3
    assert (tmp_path / "candidates.json").is_file()


def test_budget_caps_candidates(tmp_path) -> None:
    store = DreamerStore(root=tmp_path)
    out = consolidate("t1", _records(10), store=store, budget=4, enabled=True)
    assert len(out) == 4


def test_excerpt_is_redacted(tmp_path) -> None:
    store = DreamerStore(root=tmp_path)
    secret = "AKIAIOSFODNN7EXAMPLE"  # AWS-style key: C3 redaction masks this
    rec = [{"id": "r1", "summary": f"request carried key {secret} in a header"}]
    out = consolidate("t1", rec, store=store, enabled=True)
    assert secret not in out[0].text
    assert "REDACTED" in out[0].text


def test_idempotent_keeps_first_snapshot(tmp_path) -> None:
    store = DreamerStore(root=tmp_path)
    a = consolidate("t1", [{"id": "r1", "summary": "same"}], store=store, enabled=True)
    b = consolidate("t1", [{"id": "r1", "summary": "same"}], store=store, enabled=True)
    assert a[0].cid == b[0].cid
    assert len(store.list_candidates()) == 1


def test_discard_hides_from_default_view(tmp_path) -> None:
    store = DreamerStore(root=tmp_path)
    out = consolidate("t1", _records(2), store=store, enabled=True)
    store.discard(out[0].cid)
    visible = store.list_candidates()
    assert all(fc.status != STATUS_DISCARDED for fc in visible)
    assert len(store.list_candidates(include_discarded=True)) == 2
