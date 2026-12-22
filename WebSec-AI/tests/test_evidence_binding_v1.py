"""Traffic-evidence binding: roles, versioning, idempotency, persistence."""

from __future__ import annotations

import pytest

from research.evidence_binding_v1.binding_store import EvidenceBindingStore
from research.evidence_binding_v1.traffic_roles import (
    EVIDENCE_ROLES,
    EvidenceRoleError,
    TrafficRef,
    normalize_refs,
)


def test_roles_and_default() -> None:
    assert EVIDENCE_ROLES == ("baseline", "proof", "verification", "supporting")
    assert TrafficRef("t1").role == "supporting"


def test_invalid_ref_rejected() -> None:
    with pytest.raises(EvidenceRoleError):
        TrafficRef("", role="proof")
    with pytest.raises(EvidenceRoleError):
        TrafficRef("t1", role="exploit")


def test_normalize_dedupes_preserving_order() -> None:
    refs = normalize_refs(
        [
            {"traffic_id": "a", "role": "baseline"},
            "b",
            {"traffic_id": "a", "role": "baseline", "note": "late"},  # dup dropped
            {"traffic_id": "a", "role": "proof"},  # different role kept
        ]
    )
    assert [(r.traffic_id, r.role) for r in refs] == [
        ("a", "baseline"),
        ("b", "supporting"),
        ("a", "proof"),
    ]


def test_bind_increments_version(tmp_path) -> None:
    store = EvidenceBindingStore(root=tmp_path)
    r1 = store.bind("F-1", [{"traffic_id": "req-1", "role": "proof"}])
    assert r1.ok and r1.evidence_version == 1 and r1.added == 1
    r2 = store.bind("F-1", [{"traffic_id": "req-2", "role": "baseline"}])
    assert r2.evidence_version == 2 and r2.added == 1
    assert {r.traffic_id for r in r2.refs} == {"req-1", "req-2"}


def test_stale_version_rejected(tmp_path) -> None:
    store = EvidenceBindingStore(root=tmp_path)
    store.bind("F-2", ["req-1"])  # version 1
    store.bind("F-2", ["req-2"])  # version 2
    stale = store.bind("F-2", ["req-3"], expected_version=1)
    assert stale.ok is False
    assert stale.reason == "stale_version"
    assert stale.evidence_version == 2
    # The rejected write changed nothing.
    assert {r.traffic_id for r in store.get("F-2").refs} == {"req-1", "req-2"}


def test_matching_expected_version_succeeds(tmp_path) -> None:
    store = EvidenceBindingStore(root=tmp_path)
    store.bind("F-3", ["req-1"])  # version 1
    ok = store.bind("F-3", ["req-2"], expected_version=1)
    assert ok.ok and ok.evidence_version == 2


def test_reappending_same_snapshot_is_idempotent(tmp_path) -> None:
    store = EvidenceBindingStore(root=tmp_path)
    store.bind("F-4", [{"traffic_id": "req-1", "role": "proof"}])
    again = store.bind("F-4", [{"traffic_id": "req-1", "role": "proof"}])
    assert again.reason == "no_change"
    assert again.evidence_version == 1
    assert again.added == 0


def test_persistence_round_trip(tmp_path) -> None:
    EvidenceBindingStore(root=tmp_path).bind("F-5", ["req-1", "req-2"])
    reopened = EvidenceBindingStore(root=tmp_path).get("F-5")
    assert reopened.evidence_version == 1
    assert {r.traffic_id for r in reopened.refs} == {"req-1", "req-2"}


def test_unbind_bumps_version(tmp_path) -> None:
    store = EvidenceBindingStore(root=tmp_path)
    store.bind("F-6", ["req-1", "req-2"])
    res = store.unbind("F-6", "req-1")
    assert res.reason == "unbound"
    assert res.evidence_version == 2
    assert {r.traffic_id for r in res.refs} == {"req-2"}


def test_sealed_eval_root_refused(tmp_path, monkeypatch) -> None:
    # A root under datasets/evaluation must be refused.
    import src.paths as paths

    monkeypatch.setattr(paths, "DATASETS_DIR", tmp_path / "datasets", raising=False)
    sealed = tmp_path / "datasets" / "evaluation" / "x"
    with pytest.raises(ValueError):
        EvidenceBindingStore(root=sealed)
