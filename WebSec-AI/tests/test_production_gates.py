"""Production gate regression tests."""

from __future__ import annotations

import json
from pathlib import Path

from src.production.dataset_release_gate import build_dataset_release_report
from src.production.juliet_integrity import mark_historical_stale
from src.io_utils import sha256_file
from src.paths import DATA_DIR, REPORTS_DIR


def test_dataset_release_gate_ok():
    report = build_dataset_release_report()
    assert report["gate_ok"] is True
    assert report["splits"]["train"]["present"] is True
    assert (REPORTS_DIR / "production" / "DATASET_RELEASE_REPORT.md").is_file()


def test_juliet_stale_marker_and_current_hash():
    marker = mark_historical_stale()
    san = DATA_DIR / "splits" / "external_juliet_sanitized.jsonl"
    assert san.is_file()
    assert marker["marker"]["current_sanitized_sha256"] == sha256_file(san)


def test_juliet_production_comparison_lineage_if_present():
    path = REPORTS_DIR / "production" / "juliet_lineage.json"
    if not path.is_file():
        return
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload.get("aligned") is True
    assert payload.get("checkpoint_sha256")
