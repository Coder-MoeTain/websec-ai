"""NVD CVE API 2.0 connector (official documented interface).

API: https://services.nvd.nist.gov/rest/json/cves/2.0
Optional API key: NVD_API_KEY / WEBSEC_NVD_API_KEY

Task 6.38 offline fix: when using last-modified filtering, always send BOTH
``lastModStartDate`` and ``lastModEndDate`` (NVD API 2.0 pairing rule).
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any

from research.threat_intel_incremental_v1.connectors.base import ConnectorFetchResult, ThreatIntelConnector
from research.threat_intel_incremental_v1.connectors.nvd_params import NVD_API, build_nvd_cve_query_params
from research.threat_intel_incremental_v1.http_client import build_url, get_json, parse_json_body


def _api_key() -> str | None:
    return (os.environ.get("WEBSEC_NVD_API_KEY") or os.environ.get("NVD_API_KEY") or "").strip() or None


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class NvdConnector(ThreatIntelConnector):
    name = "nvd"

    def fetch(
        self,
        *,
        cve_ids: list[str] | None = None,
        since_modified: str | None = None,
        until_modified: str | None = None,
        max_results: int = 50,
        use_live_network: bool = False,
        fixtures: dict[str, Any] | None = None,
    ) -> ConnectorFetchResult:
        ts = _utc_now()
        errors: list[dict[str, Any]] = []
        records: list[dict[str, Any]] = []

        if fixtures and "nvd" in fixtures:
            payload = fixtures["nvd"]
            vulns = payload.get("vulnerabilities") or []
            for item in vulns[:max_results]:
                records.append({"_connector": "nvd", "_raw": item, "_retrieval_ts": ts})
            return ConnectorFetchResult(
                source="nvd",
                ok=True,
                records=records,
                errors=errors,
                retrieval_timestamp_utc=ts,
                live_network_used=False,
                request_count=0,
                notes="fixture_payload",
            )

        if not use_live_network:
            return ConnectorFetchResult(
                source="nvd",
                ok=True,
                records=[],
                errors=[],
                retrieval_timestamp_utc=ts,
                live_network_used=False,
                request_count=0,
                notes="live_network_disabled_no_fixture",
            )

        live = True
        headers: dict[str, str] = {}
        key = _api_key()
        if key:
            headers["apiKey"] = key

        # Bounded live policy: prefer one list query (no multi-CVE fan-out).
        if cve_ids and len(cve_ids) > 1:
            return ConnectorFetchResult(
                source="nvd",
                ok=False,
                records=[],
                errors=[
                    {
                        "error": "scope_guard_multi_cve_live_fanout_blocked",
                        "detail": "Live NVD pull allows at most one HTTP request; pass a date window or a single cveId.",
                        "retrieval_timestamp_utc": ts,
                    }
                ],
                retrieval_timestamp_utc=ts,
                live_network_used=False,
                request_count=0,
                notes="scope_guard",
            )

        try:
            if cve_ids:
                params = build_nvd_cve_query_params(cve_id=str(cve_ids[0]).upper())
            else:
                params = build_nvd_cve_query_params(
                    last_mod_start=since_modified,
                    last_mod_end=until_modified,
                    results_per_page=min(max(1, max_results), 100),
                    start_index=0,
                    now=datetime.now(timezone.utc),
                )
        except ValueError as exc:
            return ConnectorFetchResult(
                source="nvd",
                ok=False,
                records=[],
                errors=[{"error": f"invalid_nvd_params:{exc}", "retrieval_timestamp_utc": ts}],
                retrieval_timestamp_utc=ts,
                live_network_used=False,
                request_count=0,
                notes="param_validation_failed_offline",
            )

        url = build_url(NVD_API, params)
        safe_url = url
        result = get_json(url, headers=headers, timeout_s=45.0, max_retries=3, backoff_s=1.5)
        requests = 1
        if not result.ok:
            errors.append(
                {
                    "url": safe_url,
                    "error": result.error,
                    "status": result.status_code,
                    "attempts": result.attempts,
                    "retrieval_timestamp_utc": ts,
                    "query_params_keys": sorted(params.keys()),
                }
            )
            return ConnectorFetchResult(
                source="nvd",
                ok=False,
                records=[],
                errors=errors,
                retrieval_timestamp_utc=ts,
                live_network_used=live,
                request_count=requests,
                notes="nvd_cve_api_2.0_failed",
            )
        try:
            payload = parse_json_body(result)
        except Exception as exc:  # noqa: BLE001
            errors.append({"url": safe_url, "error": f"json_parse:{exc}", "retrieval_timestamp_utc": ts})
            return ConnectorFetchResult(
                source="nvd",
                ok=False,
                records=[],
                errors=errors,
                retrieval_timestamp_utc=ts,
                live_network_used=live,
                request_count=requests,
                notes="nvd_json_parse_failed",
            )

        total = payload.get("totalResults")
        vulns = payload.get("vulnerabilities") or []
        for item in vulns[:max_results]:
            records.append(
                {
                    "_connector": "nvd",
                    "_raw": item,
                    "_retrieval_ts": ts,
                    "_http_elapsed_ms": result.elapsed_ms,
                    "_nvd_total_results": total,
                    "_nvd_returned": len(vulns),
                    "_nvd_request_url_sanitized": safe_url,
                }
            )

        note = "nvd_cve_api_2.0_single_page"
        if isinstance(total, int) and total > max_results:
            note += f"; totalResults={total}_capped_at_{max_results}_no_extra_requests"
        if "lastModStartDate" in params and "lastModEndDate" in params:
            note += "; lastMod_pair_present"

        return ConnectorFetchResult(
            source="nvd",
            ok=True,
            records=records,
            errors=errors,
            retrieval_timestamp_utc=ts,
            live_network_used=live,
            request_count=requests,
            notes=note,
        )
