"""Task 6.38 — offline NVD 404 diagnosis tests (no live HTTP)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

ROOT = Path(__file__).resolve().parents[1]
BATCH = (
    ROOT
    / "datasets"
    / "retrieval"
    / "threat_intel_incremental_v1"
    / "live_batches"
    / "ti_live_637_20261217T155346Z"
)
R37 = ROOT / "datasets" / "reports" / "phase6" / "task_6_37"


def test_reconstructed_url_matches_logged_failure():
    from research.threat_intel_incremental_v1.connectors.nvd_params import NVD_API
    from research.threat_intel_incremental_v1.http_client import build_url

    meta = json.loads((BATCH / "raw_cache" / "nvd_request_metadata.json").read_text(encoding="utf-8"))
    logged = meta["errors"][0]["url"]
    # Historical (buggy) construction: start only — no lastModEndDate
    buggy = build_url(
        NVD_API,
        {
            "resultsPerPage": 20,
            "startIndex": 0,
            "lastModStartDate": "2026-12-10T00:00:00.000+00:00",
        },
    )
    assert buggy == logged
    qs = parse_qs(urlparse(logged).query)
    assert "lastModStartDate" in qs
    assert "lastModEndDate" not in qs
    assert meta["errors"][0]["status"] == 404


def test_corrected_params_include_lastmod_pair():
    from research.threat_intel_incremental_v1.connectors.nvd_params import build_nvd_cve_query_params
    from research.threat_intel_incremental_v1.http_client import build_url
    from research.threat_intel_incremental_v1.connectors.nvd_params import NVD_API

    fixed = datetime(2026, 12, 17, 15, 53, 46, tzinfo=timezone.utc)
    params = build_nvd_cve_query_params(
        last_mod_start="2026-12-10T00:00:00.000+00:00",
        results_per_page=20,
        start_index=0,
        now=fixed,
    )
    assert "lastModStartDate" in params and "lastModEndDate" in params
    assert params["lastModEndDate"].startswith("2026-12-17T15:53:46")
    url = build_url(NVD_API, params)
    qs = parse_qs(urlparse(url).query)
    assert "lastModEndDate" in qs
    assert qs["resultsPerPage"] == ["20"]


def test_end_without_start_rejected():
    from research.threat_intel_incremental_v1.connectors.nvd_params import build_nvd_cve_query_params

    with pytest.raises(ValueError, match="lastModEndDate_requires_lastModStartDate"):
        build_nvd_cve_query_params(last_mod_end="2026-12-17T00:00:00.000+00:00")


def test_range_over_120_days_rejected():
    from research.threat_intel_incremental_v1.connectors.nvd_params import build_nvd_cve_query_params

    with pytest.raises(ValueError, match="lastMod_range_exceeds_120_days"):
        build_nvd_cve_query_params(
            last_mod_start="2026-01-01T00:00:00.000+00:00",
            last_mod_end="2026-08-01T00:00:00.000+00:00",
        )


def test_connector_offline_param_validation_no_network(monkeypatch):
    from research.threat_intel_incremental_v1.connectors import nvd as nvd_mod

    def _boom(*a, **k):
        raise AssertionError("live HTTP must not be called")

    monkeypatch.setattr(nvd_mod, "get_json", _boom)
    result = nvd_mod.NvdConnector().fetch(
        since_modified=None,
        until_modified="2026-12-17T00:00:00.000+00:00",
        use_live_network=True,
        max_results=5,
    )
    assert result.ok is False
    assert result.request_count == 0
    assert result.live_network_used is False


def test_connector_builds_paired_url_before_http(monkeypatch):
    from research.threat_intel_incremental_v1.connectors import nvd as nvd_mod
    from research.threat_intel_incremental_v1.http_client import HttpResult

    captured = {}

    def fake_get(url, **kwargs):
        captured["url"] = url
        # Do not claim success with empty body in a way that parses — return controlled 200 empty vulns
        body = b'{"vulnerabilities":[],"totalResults":0}'
        return HttpResult(True, 200, body, None, 1, 1.0, url)

    monkeypatch.setattr(nvd_mod, "get_json", fake_get)
    result = nvd_mod.NvdConnector().fetch(
        since_modified="2026-12-10T00:00:00.000+00:00",
        use_live_network=True,
        max_results=20,
    )
    assert result.ok is True
    assert result.request_count == 1
    qs = parse_qs(urlparse(captured["url"]).query)
    assert "lastModStartDate" in qs and "lastModEndDate" in qs


def test_task_6_37_cisa_batch_untouched_pending():
    records = list((BATCH / "records").glob("CVE-*.json"))
    assert len(records) == 25
    for path in records:
        row = json.loads(path.read_text(encoding="utf-8"))
        assert row.get("validation_status") == "pending_validation"


def test_task_6_37_reports_still_present():
    assert (R37 / "TASK_6_37_COMPLETION_REPORT.md").exists()
    assert (R37 / "NVD_CONNECTOR_VALIDATION.md").exists()
