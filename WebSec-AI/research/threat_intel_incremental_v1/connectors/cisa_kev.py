"""CISA Known Exploited Vulnerabilities catalog connector.

Official feed:
https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from research.threat_intel_incremental_v1.connectors.base import ConnectorFetchResult, ThreatIntelConnector
from research.threat_intel_incremental_v1.http_client import get_json, parse_json_body

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class CisaKevConnector(ThreatIntelConnector):
    name = "cisa_kev"

    def fetch(
        self,
        *,
        cve_ids: list[str] | None = None,
        since_modified: str | None = None,  # noqa: ARG002 — catalog is full snapshot; filter locally
        max_results: int = 50,
        use_live_network: bool = False,
        fixtures: dict[str, Any] | None = None,
    ) -> ConnectorFetchResult:
        ts = _utc_now()
        errors: list[dict[str, Any]] = []
        records: list[dict[str, Any]] = []

        payload: dict[str, Any] | None = None
        live = False
        requests = 0

        if fixtures and "cisa_kev" in fixtures:
            payload = fixtures["cisa_kev"]
        elif use_live_network:
            live = True
            result = get_json(KEV_URL, timeout_s=45.0, max_retries=3, backoff_s=1.5)
            requests = 1
            if not result.ok:
                errors.append(
                    {
                        "url": KEV_URL,
                        "error": result.error,
                        "status": result.status_code,
                        "attempts": result.attempts,
                        "retrieval_timestamp_utc": ts,
                    }
                )
                return ConnectorFetchResult(
                    source="cisa_kev",
                    ok=False,
                    records=[],
                    errors=errors,
                    retrieval_timestamp_utc=ts,
                    live_network_used=True,
                    request_count=requests,
                    notes="kev_fetch_failed",
                )
            try:
                payload = parse_json_body(result)
            except Exception as exc:  # noqa: BLE001
                errors.append({"url": KEV_URL, "error": f"json_parse:{exc}", "retrieval_timestamp_utc": ts})
                return ConnectorFetchResult(
                    source="cisa_kev",
                    ok=False,
                    records=[],
                    errors=errors,
                    retrieval_timestamp_utc=ts,
                    live_network_used=True,
                    request_count=requests,
                    notes="kev_json_parse_failed",
                )
        else:
            return ConnectorFetchResult(
                source="cisa_kev",
                ok=True,
                records=[],
                errors=[],
                retrieval_timestamp_utc=ts,
                live_network_used=False,
                request_count=0,
                notes="live_network_disabled_no_fixture",
            )

        assert payload is not None
        want = {str(c).upper() for c in (cve_ids or [])} if cve_ids else None
        vulns = list(payload.get("vulnerabilities") or [])
        catalog_version = payload.get("catalogVersion")
        date_released = payload.get("dateReleased")
        # Prefer newest dateAdded first when capping store size
        vulns.sort(key=lambda it: str(it.get("dateAdded") or ""), reverse=True)
        for item in vulns:
            cve = str(item.get("cveID") or "").upper()
            if want is not None and cve not in want:
                continue
            records.append(
                {
                    "_connector": "cisa_kev",
                    "_raw": item,
                    "_retrieval_ts": ts,
                    "_catalog_version": catalog_version,
                    "_date_released": date_released,
                    "_kev_catalog_count": payload.get("count"),
                }
            )
            if len(records) >= max_results:
                break

        return ConnectorFetchResult(
            source="cisa_kev",
            ok=True,
            records=records,
            errors=errors,
            retrieval_timestamp_utc=ts,
            live_network_used=live,
            request_count=requests,
            notes=f"kev_catalog_version={catalog_version}",
        )
