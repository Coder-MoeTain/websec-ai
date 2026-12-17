"""Verify that dashboard status reflects saved evidence and current model readiness."""

import json

from src.config import load_config
from src.pilot import status
from src.training import lineage


def _mock_host(tmp_path, monkeypatch):
    monkeypatch.setattr(status, "ROOT", tmp_path)
    monkeypatch.setattr(status, "semgrep_status", lambda: {"status": "available"})
    monkeypatch.setattr(status, "codeql_status", lambda: {"status": "unavailable"})
    return tmp_path / load_config()["training"]["output_dir"] / "best.pt"


def test_missing_or_unreadable_case_has_no_recorded_phases(tmp_path, monkeypatch):
    _mock_host(tmp_path, monkeypatch)
    (tmp_path / "phases.json").write_text("{", encoding="utf-8")
    result = status.pilot_status(tmp_path)
    assert result["status"] == "not_run"
    assert result["phases"] == result["endpoints"] == result["findings"] == []
    assert result["prediction_summary"] is None
    assert result["tools"]["model"]["status"] == "unavailable"
    assert result["tools"]["zap"]["active_scan"] == "not_run"


def test_saved_case_results_unchanged_when_current_checkpoint_is_blocked(tmp_path, monkeypatch):
    checkpoint = _mock_host(tmp_path, monkeypatch)
    checkpoint.parent.mkdir(parents=True)
    checkpoint.write_bytes(b"checkpoint hash fixture, not weights")
    monkeypatch.setattr(lineage, "resolve_detection_threshold", lambda **_: {
        "accepted": False, "errors": ["checkpoint_hash_mismatch"],
    })
    phase = {"phase": 7, "name": "evaluation", "status": "recorded", "counts": {"ai_status": "computed"}}
    endpoint = {"url": "http://127.0.0.1:3000/", "method": "GET", "state": "not_tested"}
    finding = {"finding_id": "ai:1", "manual_status": "not_tested", "published_as_confirmed": False}
    metrics = {"ai": {"status": "computed", "samples": 1}}
    data = {
        "phases": {"phases": [phase]},
        "endpoint_inventory": {"application": "Lab fixture", "endpoints": [endpoint]},
        "correlated_findings": {"findings": [finding]},
        "pilot_metrics": metrics,
        "websec_ai_predictions": {"summary": {"scored": 1}, "raw_input": "not dashboard data"},
        "acceptance": {"decision": "experimental"},
    }
    for name, payload in data.items():
        (tmp_path / f"{name}.json").write_text(json.dumps(payload), encoding="utf-8")

    result = status.pilot_status(tmp_path)
    assert result["status"] == "recorded"
    assert result["application"] == "Lab fixture"
    assert result["decision"] == "experimental"
    assert result["phases"] == [phase]
    assert result["endpoints"] == [endpoint]
    assert result["findings"] == [finding]
    assert result["metrics"] == metrics
    assert result["prediction_summary"] == {"scored": 1}
    assert "raw_input" not in repr(result)
    model = result["tools"]["model"]
    assert model["checkpoint_present"] is True
    assert model["status"] == "blocked"
    assert "checkpoint_hash_mismatch" in model["message"]


def test_matching_binding_is_not_a_claim_of_successful_inference(tmp_path, monkeypatch):
    checkpoint = _mock_host(tmp_path, monkeypatch)
    checkpoint.parent.mkdir(parents=True)
    checkpoint.write_bytes(b"checkpoint hash fixture, not weights")
    monkeypatch.setattr(lineage, "resolve_detection_threshold", lambda **_: {
        "accepted": True, "threshold": 0.35,
    })

    model = status.pilot_status(tmp_path)["tools"]["model"]
    assert model["status"] == "binding_verified"
    assert "when scoring runs" in model["message"]
