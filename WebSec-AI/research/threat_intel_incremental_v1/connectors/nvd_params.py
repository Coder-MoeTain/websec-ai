"""NVD CVE API 2.0 query-parameter helpers (offline-testable; no network I/O).

Official API (documented publicly; not re-fetched in Task 6.38):
https://services.nvd.nist.gov/rest/json/cves/2.0
https://nvd.nist.gov/developers/vulnerabilities

Known public rule used here (parameter pairing):
When filtering by last-modified timestamps, BOTH ``lastModStartDate`` and
``lastModEndDate`` must be supplied together; maximum range is 120 consecutive days.
The same pairing rule applies to ``pubStartDate`` / ``pubEndDate``.

Timestamp format expected by the API:
``yyyy-MM-ddTHH:mm:ss.SSS[+|-]HH:MM`` (ISO-8601 with milliseconds and offset).
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_TS_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}([+-]\d{2}:\d{2}|Z)$"
)
MAX_RANGE_DAYS = 120


def format_nvd_timestamp(dt: datetime) -> str:
    """Format a timezone-aware datetime for NVD API 2.0 date filters."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt = dt.astimezone(timezone.utc)
    # Use explicit +00:00 (Z also accepted by many clients; offset form matches 6.37 intent)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{int(dt.microsecond / 1000):03d}+00:00"


def normalize_nvd_timestamp(value: str) -> str:
    """Accept common ISO inputs; normalize to NVD millisecond+offset form when possible."""
    raw = (value or "").strip()
    if not raw:
        raise ValueError("empty_timestamp")
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    # already good
    if NVD_TS_RE.match(raw):
        if raw.endswith("+00:00") or re.search(r"[+-]\d{2}:\d{2}$", raw):
            # ensure milliseconds present (already required by regex)
            return raw
    # try fromisoformat (handles '2026-12-10T00:00:00+00:00' without millis)
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ValueError(f"unsupported_timestamp:{value}") from exc
    return format_nvd_timestamp(dt)


def build_nvd_cve_query_params(
    *,
    cve_id: str | None = None,
    last_mod_start: str | None = None,
    last_mod_end: str | None = None,
    results_per_page: int = 20,
    start_index: int = 0,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build query params for a single NVD list/detail request.

    Raises ValueError for invalid pairing or ranges (offline guard).
    """
    if cve_id:
        return {"cveId": str(cve_id).upper()}

    page = min(max(1, int(results_per_page)), 100)
    params: dict[str, Any] = {
        "resultsPerPage": page,
        "startIndex": max(0, int(start_index)),
    }

    if last_mod_start and not last_mod_end:
        # Auto-complete end = now (UTC) so callers can pass only a start window.
        end_dt = now or datetime.now(timezone.utc)
        last_mod_end = format_nvd_timestamp(end_dt)
    if last_mod_end and not last_mod_start:
        raise ValueError("lastModEndDate_requires_lastModStartDate")

    if last_mod_start or last_mod_end:
        assert last_mod_start and last_mod_end
        start = normalize_nvd_timestamp(last_mod_start)
        end = normalize_nvd_timestamp(last_mod_end)
        start_dt = datetime.fromisoformat(start)
        end_dt = datetime.fromisoformat(end)
        if end_dt < start_dt:
            raise ValueError("lastModEndDate_before_lastModStartDate")
        if (end_dt - start_dt) > timedelta(days=MAX_RANGE_DAYS):
            raise ValueError(f"lastMod_range_exceeds_{MAX_RANGE_DAYS}_days")
        params["lastModStartDate"] = start
        params["lastModEndDate"] = end

    return params
