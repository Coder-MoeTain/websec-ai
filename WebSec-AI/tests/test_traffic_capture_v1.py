"""Traffic capture: lab-only, redacted at rest, binds to findings via C2."""

from __future__ import annotations

import pytest

from research.traffic_capture_v1 import (
    TrafficEvidenceBinder,
    TrafficRecorder,
    TrafficScopeError,
)

LAB = "http://127.0.0.1:3000"


def _exchange(url=LAB + "/login", status=200):
    return {
        "method": "POST",
        "url": url,
        "status": status,
        "request_headers": {"Authorization": "Bearer SECRET-TOKEN-XYZ", "Accept": "application/json"},
        "response_headers": {"Content-Type": "application/json"},
        "request_body": "user=pat&key=AKIAIOSFODNN7EXAMPLE",
        "response_body": '{"ok":true}',
    }


def test_records_lab_exchange(tmp_path) -> None:
    rec = TrafficRecorder(root=tmp_path).record(_exchange())
    assert rec.tid
    assert rec.method == "POST"
    assert rec.status == 200


def test_refuses_off_lab_exchange(tmp_path) -> None:
    recorder = TrafficRecorder(root=tmp_path)
    with pytest.raises(TrafficScopeError):
        recorder.record(_exchange(url="http://evil.example/login"))
    assert recorder.all() == []  # nothing stored off-lab


def test_credentials_redacted_at_rest(tmp_path) -> None:
    rec = TrafficRecorder(root=tmp_path).record(_exchange())
    blob = str(rec.to_dict())
    assert "SECRET-TOKEN-XYZ" not in blob
    assert "AKIAIOSFODNN7EXAMPLE" not in blob


def test_persists_across_instances(tmp_path) -> None:
    rec = TrafficRecorder(root=tmp_path).record(_exchange())
    reopened = TrafficRecorder(root=tmp_path)
    assert reopened.get(rec.tid) is not None


def test_bind_exchange_to_finding(tmp_path) -> None:
    recorder = TrafficRecorder(root=tmp_path / "traffic")
    rec = recorder.record(_exchange())
    binder = TrafficEvidenceBinder(binding_root=tmp_path / "binding")
    result = binder.bind("finding-1", rec.tid, role="proof", note="login response")
    assert result["ok"] is True
    assert result["evidence_version"] == 1
    assert any(r["traffic_id"] == rec.tid and r["role"] == "proof" for r in result["refs"])


def test_bind_rejects_unknown_role(tmp_path) -> None:
    binder = TrafficEvidenceBinder(binding_root=tmp_path)
    with pytest.raises(Exception):
        binder.bind("finding-1", "t-1", role="not_a_role")
