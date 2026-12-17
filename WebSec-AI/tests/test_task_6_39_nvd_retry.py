"""Task 6.39 — offline tests for approved NVD retry constraints (no live HTTP here)."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "datasets" / "reports" / "phase6" / "task_6_39"
BATCH_637 = (
    ROOT
    / "datasets"
    / "retrieval"
    / "threat_intel_incremental_v1"
    / "live_batches"
    / "ti_live_637_20261217T155346Z"
)


def test_preflight_config_has_paired_lastmod():
    cfg = json.loads((REPORT / "NVD_LIVE_RETRY_CONFIG.json").read_text(encoding="utf-8"))
    params = cfg["query_params"]
    assert "lastModStartDate" in params and "lastModEndDate" in params
    assert params["resultsPerPage"] == 20
    assert cfg["request_count"] == 1
    assert cfg["no_automatic_retries"] is True
    assert cfg["cisa_live_request"] is False
    qs = parse_qs(urlparse(cfg["sanitized_url"]).query)
    assert "lastModEndDate" in qs


def test_one_request_budget_and_no_retry_client(monkeypatch):
    from research.threat_intel_incremental_v1 import http_client

    calls = {"n": 0}

    class FakeResp:
        status = 200

        def read(self):
            return b'{"vulnerabilities":[],"totalResults":0}'

        def getcode(self):
            return 200

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class FakeOpener:
        def open(self, req, timeout=30):
            calls["n"] += 1
            return FakeResp()

    monkeypatch.setattr(http_client.time, "sleep", lambda _s: None)
    result = http_client.get_json(
        "https://example.invalid/nvd",
        opener=FakeOpener(),
        max_retries=1,
        backoff_s=0,
    )
    assert result.ok
    assert result.attempts == 1
    assert calls["n"] == 1


def test_404_does_not_retry(monkeypatch):
    from io import BytesIO

    from research.threat_intel_incremental_v1 import http_client
    import urllib.error

    calls = {"n": 0}

    class FakeOpener:
        def open(self, req, timeout=30):
            calls["n"] += 1
            raise urllib.error.HTTPError(
                getattr(req, "full_url", "https://example.invalid/nvd"),
                404,
                "Not Found",
                hdrs=None,
                fp=BytesIO(b"not found"),
            )

    monkeypatch.setattr(http_client.time, "sleep", lambda _s: None)
    result = http_client.get_json(
        "https://example.invalid/nvd",
        opener=FakeOpener(),
        max_retries=1,
        backoff_s=0,
    )
    assert not result.ok
    assert result.status_code == 404
    assert calls["n"] == 1
    assert result.attempts == 1


def test_cisa_batch_still_25_pending():
    recs = list((BATCH_637 / "records").glob("CVE-*.json"))
    assert len(recs) == 25
    for p in recs:
        row = json.loads(p.read_text(encoding="utf-8"))
        assert row["validation_status"] == "pending_validation"


def test_cross_source_classifier_offline():
    from research.threat_intel_incremental_v1.live_retry_639 import _cross_source
    from research.threat_intel_incremental_v1.schemas import VulnRecord

    nvd = [
        VulnRecord(
            canonical_id="CVE-2022-0342",
            source_identifier="nvd::CVE-2022-0342",
            ingestion_timestamp="t",
            source_record_hash="a",
            normalized_record_hash="b",
            description="nvd desc",
            validation_status="pending_validation",
        )
    ]
    cisa = {
        "CVE-2022-0342": {
            "canonical_id": "CVE-2022-0342",
            "description": "kev short",
            "kev_status": True,
            "validation_status": "pending_validation",
        },
        "CVE-2099-11111": {"canonical_id": "CVE-2099-11111", "kev_status": True},
    }
    out = _cross_source(nvd, cisa)
    assert out["summary"]["matching_cve_ids"] == 1
    assert out["summary"]["nvd_only"] == 0
    assert out["summary"]["kev_only"] == 1
    assert out["summary"]["matching_with_differing_metadata"] >= 1
