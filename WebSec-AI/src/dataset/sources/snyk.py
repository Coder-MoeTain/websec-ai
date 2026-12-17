"""Snyk source check.

https://github.com/snyk/vuln-code-db was not present when this collector was
written. The Snyk Vulnerability Database is documented as a separately licensed
feed. This module confirms whether the repository exists and does not scrape
security.snyk.io.
"""

from __future__ import annotations

import json
from typing import Any

from src.net import DownloadError, fetch_bytes


def check_repository(repository: str = "snyk/vuln-code-db") -> dict[str, Any]:
    url = f"https://api.github.com/repos/{repository}"
    try:
        payload = json.loads(fetch_bytes(url, timeout=30).decode("utf-8"))
    except DownloadError as exc:
        missing = "HTTP 404" in str(exc)
        return {
            "status": "failed",
            "repository": repository,
            "url": f"https://github.com/{repository}",
            "http_error": str(exc),
            "records": 0,
            "reason": (
                "The GitHub repository does not exist."
                if missing
                else "The GitHub repository could not be read."
            ),
            "note": (
                "Snyk documents its Vulnerability Database as separately licensed Application and "
                "Operating System feeds. This project does not scrape security.snyk.io and does not invent samples."
            ),
        }
    return {
        "status": "ok",
        "repository": repository,
        "private": payload.get("private"),
        "license": (payload.get("license") or {}).get("spdx_id") if isinstance(payload.get("license"), dict) else None,
        "default_branch": payload.get("default_branch"),
        "records": 0,
        "note": "Repository metadata was readable. No code samples were parsed from an undocumented layout.",
    }
