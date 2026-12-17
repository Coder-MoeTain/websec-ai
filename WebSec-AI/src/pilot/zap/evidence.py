"""Read existing ZAP session evidence. Never start, configure, or proxy a scan."""

from __future__ import annotations

import argparse
import json
import os
import tempfile
from collections.abc import Callable
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic, sleep
from typing import Any
from urllib.parse import urlsplit

import httpx

from src.paths import REPORTS_DIR

REPORT_PATH = REPORTS_DIR / "pilot" / "zap" / "latest.json"
LAB_ORIGIN = "http://127.0.0.1:3000"
ZAP_ORIGIN = "http://127.0.0.1:8090"
PAGE_SIZE = 100
MAX_RECORDS = 1000
MAX_RESPONSE = 4 * 1024 * 1024
VIEW_TIMEOUT_SECONDS = 5
MAX_PASSIVE_WAIT_SECONDS = 300
ALERT_FIELDS = ("id", "alertRef", "alert", "risk", "confidence", "method", "cweid",
                "evidence", "solution", "description", "messageId", "sourceid")
READ_ONLY_VIEWS = {("core", "version"), ("core", "urls"), ("alert", "alerts"),
                   ("pscan", "recordsToScan")}


class EvidenceError(RuntimeError):
    """The ZAP API or its evidence could not be read."""


def _origin(url: str) -> str:
    if "\\" in url or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url):
        raise ValueError("Invalid URL")
    parts = urlsplit(url)
    if (parts.scheme != "http" or parts.hostname != "127.0.0.1"
            or parts.username is not None or not parts.port):
        raise ValueError("Use literal loopback HTTP with an explicit port")
    return f"http://127.0.0.1:{parts.port}"


def _configured_origin(url: str) -> str:
    origin = _origin(url)
    if url not in {origin, origin + "/"}:
        raise ValueError("Specify a loopback origin without a path, query, or fragment")
    return origin


def _in_scope(url: Any, lab: str) -> bool:
    try:
        return isinstance(url, str) and _origin(url) == lab
    except ValueError:
        return False


def _get(
    client: httpx.Client, url: str, *, key: str = "", deadline: float | None = None, **params: Any,
) -> bytes:
    timeout = VIEW_TIMEOUT_SECONDS
    if deadline is not None:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise EvidenceError("Timed out waiting for the existing ZAP passive queue to empty.")
        timeout = min(remaining, timeout)
    if any(not "!" <= char <= "~" for char in key):
        raise EvidenceError("The ZAP API key must be printable ASCII without whitespace.")
    try:
        # Set the operator's key only on this request; client defaults must not
        # supply either a query API key or a previous request's header.
        request = client.build_request("GET", url, timeout=timeout)
        request.url = request.url.copy_with(params=params)
        request.headers.pop("X-ZAP-API-Key", None)
        if key:
            request.headers["X-ZAP-API-Key"] = key
        with closing(client.send(request, stream=True, auth=None, follow_redirects=False)) as response:
            if deadline is not None and monotonic() >= deadline:
                raise EvidenceError("Timed out waiting for the existing ZAP passive queue to empty.")
            if not response.is_success:
                raise EvidenceError(f"{url} returned HTTP {response.status_code}. Redirects are never followed.")
            body = bytearray()
            for chunk in response.iter_bytes():
                if deadline is not None and monotonic() >= deadline:
                    raise EvidenceError("Timed out waiting for the existing ZAP passive queue to empty.")
                body.extend(chunk)
                if len(body) > MAX_RESPONSE:
                    raise EvidenceError(f"{url} exceeded the response size limit.")
            return bytes(body)
    except httpx.TimeoutException as exc:
        raise EvidenceError(f"Timed out reading {url} ({type(exc).__name__}).") from None
    except httpx.HTTPError as exc:
        raise EvidenceError(f"Could not read {url} ({type(exc).__name__}).") from None


def _view(
    client: httpx.Client, zap: str, key: str, component: str, field: str, kind: type | tuple[type, ...],
    *, deadline: float | None = None, **params: Any,
) -> Any:
    if (component, field) not in READ_ONLY_VIEWS:
        raise ValueError("Only read-only ZAP evidence views are allowed.")
    raw = _get(client, f"{zap}/JSON/{component}/view/{field}/", key=key, deadline=deadline, **params)
    try:
        payload = json.loads(raw)
    except (ValueError, RecursionError):
        raise EvidenceError(f"ZAP view {field} returned invalid JSON.") from None
    value = payload.get(field) if isinstance(payload, dict) else None
    if not isinstance(value, kind):
        raise EvidenceError(f"ZAP view {field} returned an unexpected response.")
    return value


def version(client: httpx.Client, *, zap_url: str, api_key: str = "") -> str:
    """Check only the configured loopback ZAP API; do not contact a target."""
    release = _view(client, _configured_origin(zap_url), api_key, "core", "version", str)
    if not release.strip():
        raise EvidenceError("ZAP view version returned an empty version.")
    return release


def collect(
    client: httpx.Client, *, lab_url: str, zap_url: str, api_key: str = "",
    wait_passive_seconds: int | None = None,
    verify_lab_homepage: bool = False,
    on_passive_pending: Callable[[int], None] | None = None,
) -> dict[str, Any]:
    if wait_passive_seconds is not None and (
        type(wait_passive_seconds) is not int or not 1 <= wait_passive_seconds <= MAX_PASSIVE_WAIT_SECONDS
    ):
        raise ValueError(f"Passive wait must be between 1 and {MAX_PASSIVE_WAIT_SECONDS} seconds.")
    lab, zap = _configured_origin(lab_url), _configured_origin(zap_url)
    if lab == zap:
        raise ValueError("Lab and ZAP must use separate ports")
    if verify_lab_homepage:
        raise ValueError("The passive ZAP importer cannot request the target homepage.")

    def view(
        component: str, field: str, kind: type | tuple[type, ...],
        *, deadline: float | None = None, **params: Any,
    ) -> Any:
        return _view(client, zap, api_key, component, field, kind, deadline=deadline, **params)

    def pending_count(deadline: float | None = None) -> int:
        value = view("pscan", "recordsToScan", (str, int), deadline=deadline)
        if not str(value).isascii() or not str(value).isdecimal():
            raise EvidenceError("ZAP returned an invalid passive queue count.")
        try:
            pending = int(value)
        except ValueError as exc:
            raise EvidenceError("ZAP returned an invalid passive queue count.") from exc
        if on_passive_pending is not None:
            on_passive_pending(pending)
        return pending

    release = version(client, zap_url=zap, api_key=api_key)
    passive_wait = None
    if wait_passive_seconds is not None:
        passive_wait = _wait_for_passive_queue(pending_count, wait_passive_seconds)
    urls = view("core", "urls", list, baseurl=lab + "/")
    urls = sorted({url for url in urls if _in_scope(url, lab)})
    alerts = {}
    truncated = False
    for start in range(0, MAX_RECORDS, PAGE_SIZE):
        batch = view("alert", "alerts", list, baseurl=lab + "/", start=start, count=PAGE_SIZE)
        if len(batch) > PAGE_SIZE or any(not isinstance(item, dict) for item in batch):
            raise EvidenceError("ZAP returned a malformed alert page.")
        for item in batch:
            if not _in_scope(item.get("url"), lab):
                continue
            alert = {field: item[field] for field in ALERT_FIELDS
                     if isinstance(item.get(field), (str, int))}
            alert.update(url=item["url"], validation_status="needs_validation")
            identity = json.dumps(alert, sort_keys=True)
            alerts[identity] = alert
        if len(batch) < PAGE_SIZE:
            break
    else:
        truncated = True
    pending = pending_count()
    if passive_wait is not None and pending:
        raise EvidenceError("The ZAP passive queue was no longer empty at the end of the import.")
    return {
        "status": "imported", "source": "OWASP ZAP", "version": release,
        "target": lab, "imported_at": datetime.now(timezone.utc).isoformat(),
        "target_verification": "exact_origin_filter_only",
        "passive_queue_remaining": pending, "discovered_urls": urls[:MAX_RECORDS],
        **({"passive_wait": passive_wait} if passive_wait is not None else {}),
        "alerts": [{**alert, "evidence_ref": f"#/alerts/{index}"} for index, alert in enumerate(alerts.values())],
        "truncated": truncated or len(urls) > MAX_RECORDS,
        "limitations": [
            "Snapshot of existing ZAP session data. The passive queue count is session-wide.",
            "Discovered URLs do not establish tested coverage. Alerts require independent validation.",
        ],
    }


def _wait_for_passive_queue(read_pending: Callable[[float], int], timeout: int) -> dict[str, Any]:
    started = monotonic()
    deadline = started + timeout
    polls = 0
    while monotonic() < deadline:
        pending = read_pending(deadline)
        polls += 1
        now = monotonic()
        if now >= deadline:
            break
        if pending == 0:
            return {"polls": polls, "elapsed_seconds": round(now - started, 3), "timeout_seconds": timeout}
        sleep(min(1, deadline - now))
    raise EvidenceError("Timed out waiting for the existing ZAP passive queue to empty.")


def save_report(report: dict[str, Any], path: Path = REPORT_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        temp = Path(handle.name)
        try:
            json.dump(report, handle, indent=2)
            handle.write("\n")
            handle.close()
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


def read_report(path: Path = REPORT_PATH) -> dict[str, Any] | None:
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    if not isinstance(report, dict) or report.get("status") != "imported":
        raise ValueError("Invalid saved ZAP evidence snapshot.")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wait-passive-seconds", type=int, metavar="SECONDS",
                        help=f"Wait up to {MAX_PASSIVE_WAIT_SECONDS} seconds for the existing passive queue to empty.")
    args = parser.parse_args()
    try:
        with httpx.Client(timeout=5, trust_env=False) as client:
            report = collect(client, lab_url=os.getenv("WEBSEC_ZAP_LAB_URL", LAB_ORIGIN),
                             zap_url=os.getenv("WEBSEC_ZAP_API_URL", ZAP_ORIGIN),
                             api_key=os.getenv("WEBSEC_ZAP_API_KEY", ""),
                             wait_passive_seconds=args.wait_passive_seconds)
        save_report(report)
    except KeyboardInterrupt:
        parser.exit(130, "ZAP evidence import cancelled; no scan was stopped.\n")
    except (EvidenceError, ValueError, OSError) as exc:
        parser.exit(1, f"ZAP import failed: {exc}\n")
    print(f"Imported {len(report['discovered_urls'])} URLs and {len(report['alerts'])} alerts to {REPORT_PATH}")


if __name__ == "__main__":
    main()
