"""Asset test-coverage ledger tests."""

from __future__ import annotations

import pytest

from research.evidence_binding_v1.coverage_ledger import CoverageLedger


def test_record_and_coverage_for(tmp_path) -> None:
    ledger = CoverageLedger(root=tmp_path)
    ledger.record("asset:login", "zap_passive", status="tested", intent_id="i1")
    ledger.record("asset:login", "static_analysis", status="tested")
    cov = ledger.coverage_for("asset:login")
    assert cov["n_records"] == 2
    assert cov["tested"] is True
    assert cov["tools"] == ["static_analysis", "zap_passive"]


def test_untested_asset_reported(tmp_path) -> None:
    ledger = CoverageLedger(root=tmp_path)
    ledger.record("asset:a", "zap_passive", status="tested")
    ledger.record("asset:b", "zap_passive", status="skipped")
    summary = ledger.summary()
    assert summary["n_assets"] == 2
    assert summary["tested_assets"] == ["asset:a"]
    assert summary["untested_assets"] == ["asset:b"]
    assert summary["coverage_ratio"] == 0.5


def test_invalid_status_rejected(tmp_path) -> None:
    ledger = CoverageLedger(root=tmp_path)
    with pytest.raises(ValueError):
        ledger.record("asset:a", "zap_passive", status="exploited")


def test_missing_fields_rejected(tmp_path) -> None:
    ledger = CoverageLedger(root=tmp_path)
    with pytest.raises(ValueError):
        ledger.record("", "zap_passive")
    with pytest.raises(ValueError):
        ledger.record("asset:a", "")


def test_persistence_round_trip(tmp_path) -> None:
    CoverageLedger(root=tmp_path).record("asset:x", "nikto_passive", status="tested")
    reopened = CoverageLedger(root=tmp_path)
    assert reopened.assets() == ["asset:x"]
    assert reopened.coverage_for("asset:x")["tested"] is True


def test_empty_summary(tmp_path) -> None:
    summary = CoverageLedger(root=tmp_path).summary()
    assert summary["n_assets"] == 0
    assert summary["coverage_ratio"] == 0.0
