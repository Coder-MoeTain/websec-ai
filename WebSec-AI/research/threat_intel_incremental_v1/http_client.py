"""Bounded HTTP client with retries, timeouts, and backoff (stdlib urllib)."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any


@dataclass
class HttpResult:
    ok: bool
    status_code: int | None
    body: bytes
    error: str | None = None
    attempts: int = 1
    elapsed_ms: float = 0.0
    url: str = ""


def get_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout_s: float = 30.0,
    max_retries: int = 3,
    backoff_s: float = 1.0,
    opener: Any | None = None,
) -> HttpResult:
    """GET JSON/bytes with exponential backoff. ``opener`` injectable for tests."""
    hdrs = {"User-Agent": "WebSec-AI-TI-Research/1.0 (research-only; contact=local)", **(headers or {})}
    last_err: str | None = None
    last_status: int | None = None
    body = b""
    t0 = time.perf_counter()
    for attempt in range(1, max_retries + 1):
        try:
            req = urllib.request.Request(url, headers=hdrs, method="GET")
            if opener is not None:
                with opener.open(req, timeout=timeout_s) as resp:
                    body = resp.read()
                    status = getattr(resp, "status", None) or resp.getcode()
            else:
                with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                    body = resp.read()
                    status = getattr(resp, "status", None) or resp.getcode()
            elapsed = (time.perf_counter() - t0) * 1000
            if status == 429 or (status is not None and status >= 500):
                last_status = int(status)
                last_err = f"http_{status}"
                if attempt < max_retries:
                    time.sleep(backoff_s * (2 ** (attempt - 1)))
                    continue
                return HttpResult(False, last_status, body, last_err, attempt, elapsed, url)
            return HttpResult(True, int(status) if status else 200, body, None, attempt, elapsed, url)
        except urllib.error.HTTPError as exc:
            last_status = exc.code
            body = exc.read() if hasattr(exc, "read") else b""
            last_err = f"http_error_{exc.code}"
            if exc.code in {429, 500, 502, 503, 504} and attempt < max_retries:
                time.sleep(backoff_s * (2 ** (attempt - 1)))
                continue
            elapsed = (time.perf_counter() - t0) * 1000
            return HttpResult(False, last_status, body, last_err, attempt, elapsed, url)
        except Exception as exc:  # noqa: BLE001 — record failure without crashing store
            last_err = f"{type(exc).__name__}:{exc}"
            if attempt < max_retries:
                time.sleep(backoff_s * (2 ** (attempt - 1)))
                continue
            elapsed = (time.perf_counter() - t0) * 1000
            return HttpResult(False, last_status, body, last_err, attempt, elapsed, url)
    elapsed = (time.perf_counter() - t0) * 1000
    return HttpResult(False, last_status, body, last_err or "unknown", max_retries, elapsed, url)


def parse_json_body(result: HttpResult) -> Any:
    if not result.ok:
        raise RuntimeError(result.error or "http_failed")
    return json.loads(result.body.decode("utf-8"))


def build_url(base: str, params: dict[str, Any]) -> str:
    q = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None and v != ""})
    return f"{base}?{q}" if q else base
