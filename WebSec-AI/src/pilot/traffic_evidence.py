"""Normalize already captured HTTP evidence from bounded UTF-8 JSON.

Supported inputs (``kind``):
* ``har``: HAR 1.2 ``log.entries``.
* ``zap``: portable API JSON with any of ``messages`` (Core messages with
  ``requestHeader`` / ``responseHeader``), ``alerts``, and ``urls``. Also
  accepts the pilot's saved snapshot with ``discovered_urls`` and ``alerts``.
  Portable alerts with an explicit per-alert ``source: "passive"`` and no
  unverified numeric source field are labeled passive; numeric ``sourceid``
  alerts are classified as unknown.
  An origin-form request needs an explicit message URL or a known origin/
  scheme; a Host header alone does not establish a scheme.
* ``http``: an array of records or an object with ``records`` (or ``traffic``)
  and optional ``alerts``. Records take ``request`` / ``response`` objects,
  or flat ``url``, ``method``, ``status``, and ``request_headers`` /
  ``response_headers``. Headers may be name/value objects or a name-to-value
  map. ``timestamp`` and ``started_at`` accept timezone-aware ISO timestamps
  or Unix milliseconds.
* ``assessment``: a manifest object with inline ``traffic`` and/or ``alerts``,
  or ``artifacts`` containing ``{"kind": "har|zap|http", "data": ...}``
  objects. No file references are resolved.

The original byte digest is ``input_sha256``. Each record's ``source`` gives
the input kind, collection and first zero-based index. IDs and deduplication
use only normalized fields, so requests differing only in discarded data
can collapse. URL-only observations have no method or status and are not
HTTP exchanges. Paths and bounded alert titles are retained as untrusted
metadata; this is not a general anonymizer.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import unicodedata
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit, urlunsplit

SCHEMA_VERSION = 1
MAX_INPUT_BYTES = 4 * 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 100_000
MAX_RECORDS = 2_000  # Shared across collections, including invalid records.
MAX_ARTIFACTS = 64
MAX_URL_LENGTH = 4_096
MAX_HEADER_BYTES = 32_768  # Also bounds the character prefix of raw header blocks.
MAX_HEADERS = 100
MAX_HEADER_VALUE = 4_096
MAX_COOKIES = 100
MAX_ALERT_TITLE = 160

_KINDS = frozenset({"har", "zap", "http", "assessment"})
_METHOD = re.compile(r"[A-Za-z][A-Za-z0-9!#$%&'*+.^_`|~-]{0,23}\Z")
_HOST = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\Z", re.ASCII)
_RULE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}\Z", re.ASCII)
_MILLISECONDS = re.compile(r"[0-9]{1,15}\Z", re.ASCII)
_ISO_TIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})\Z",
)
_REQUEST_LINE = re.compile(r"([^ \t]+)[ \t]+([^ \t]+)[ \t]+HTTP/\d(?:\.\d)?\Z", re.ASCII)
_STATUS_LINE = re.compile(r"HTTP/\d(?:\.\d)?[ \t]+([1-5][0-9]{2})(?:[ \t].*)?\Z", re.ASCII)
_HEADER_END = re.compile(r"\r?\n\r?\n")
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_HEADER_NAMES = frozenset("""
    accept accept-encoding accept-language access-control-allow-credentials
    access-control-allow-methods access-control-allow-origin authorization
    cache-control connection content-disposition content-encoding content-length
    content-security-policy content-security-policy-report-only content-type cookie
    date etag expires host if-modified-since if-none-match last-modified location
    origin pragma proxy-authenticate proxy-authorization range referer retry-after
    server set-cookie strict-transport-security transfer-encoding user-agent vary
    www-authenticate x-content-type-options x-forwarded-for x-frame-options
    x-xss-protection
""".split())
# Keep only known media types, never parameters (which can carry arbitrary values).
_MEDIA_TYPES = frozenset("""
    application/gzip application/javascript application/json application/ld+json
    application/octet-stream application/pdf application/problem+json application/xml
    application/x-www-form-urlencoded application/xhtml+xml application/zip
    font/woff font/woff2 image/avif image/gif image/jpeg image/png image/svg+xml
    image/webp image/x-icon multipart/form-data text/css text/csv text/event-stream
    text/html text/javascript text/plain text/xml
""".split())
_SEVERITY = {"0": "informational", "1": "low", "2": "medium", "3": "high",
             "info": "informational", "informational": "informational", "low": "low",
             "medium": "medium", "high": "high", "critical": "critical"}
_CONFIDENCE = {"0": "false_positive", "1": "low", "2": "medium", "3": "high",
               "4": "confirmed", "false positive": "false_positive", "low": "low",
               "medium": "medium", "high": "high", "confirmed": "confirmed"}


def _reject_json(_: str) -> Any:
    raise ValueError("Unsupported JSON number")


def _json_int(value: str) -> int:
    return int(value) if len(value) <= 20 else _reject_json(value)


def _json_float(value: str) -> float:
    result = float(value) if len(value) <= 64 else _reject_json(value)
    return result if math.isfinite(result) else _reject_json(value)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _check_json_limits(root: Any) -> None:
    # Keep a stack of iterators rather than making a second copy of wide arrays.
    stack = [iter((root,))]
    count = 0
    while stack:
        item = next(stack[-1], _END)
        if item is _END:
            stack.pop()
            continue
        count += 1
        if count > MAX_JSON_NODES or len(stack) > MAX_JSON_DEPTH:
            raise ValueError("JSON structural limit exceeded")
        if isinstance(item, dict):
            stack.append(iter(item.values()))
        elif isinstance(item, list):
            stack.append(iter(item))


_END = object()


def _object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _clean_url(value: Any) -> str | None:
    if not isinstance(value, str) or not value or len(value) > MAX_URL_LENGTH:
        return None
    if "\\" in value or any(c.isspace() or unicodedata.category(c).startswith("C") for c in value):
        return None
    try:
        parts = urlsplit(value)
        scheme, hostname = parts.scheme, parts.hostname
        if scheme not in {"http", "https"} or not hostname:
            return None
        authority = parts.netloc.rsplit("@", 1)[-1]
        if authority.startswith("["):
            host = f"[{ipaddress.IPv6Address(hostname)}]"
            if not re.fullmatch(r"\[[^\]]+\](?::[0-9]{1,5})?", authority, re.ASCII):
                return None
            if "%" in hostname:  # Do not keep interface zone identifiers.
                return None
        else:
            if not re.fullmatch(r"[^:\[\]]+(?::[0-9]{1,5})?", authority, re.ASCII):
                return None
            host = hostname.encode("idna").decode("ascii").lower()
            if len(host) > 254 or not all(_HOST.fullmatch(label) for label in host.removesuffix(".").split(".")):
                return None
        port = parts.port
        if port == 0:
            return None
    except (ValueError, UnicodeError):
        return None
    return urlunsplit((scheme, f"{host}:{port}" if port is not None else host, parts.path, "", ""))


def _method(value: Any) -> str | None:
    if isinstance(value, str) and len(value) <= 24 and _METHOD.fullmatch(value):
        return value.upper()
    return None


def _status(value: Any) -> int | None:
    if isinstance(value, str) and len(value) == 3 and value.isascii() and value.isdecimal():
        value = int(value)
    return value if type(value) is int and 100 <= value <= 599 else None


def _timestamp(value: Any) -> str | None:
    try:
        if isinstance(value, str) and len(value) <= 40 and _ISO_TIME.fullmatch(value):
            timestamp = datetime.fromisoformat(value).astimezone(timezone.utc)
        elif type(value) is int or (isinstance(value, str) and _MILLISECONDS.fullmatch(value)):
            timestamp = _EPOCH + timedelta(milliseconds=int(value))
        else:
            return None
    except (ValueError, OverflowError):
        return None
    return timestamp.isoformat().replace("+00:00", "Z")


def _media_type(value: Any) -> str | None:
    if isinstance(value, str) and len(value) <= MAX_HEADER_VALUE:
        media_type = value.partition(";")[0].strip().lower()
        if media_type in _MEDIA_TYPES:
            return media_type
    return None


def _header_pairs(value: Any) -> list[tuple[str, Any]]:
    if isinstance(value, dict):
        pairs = value.items()
    elif isinstance(value, list):
        pairs = ((item.get("name"), item.get("value")) for item in value[:MAX_HEADERS] if isinstance(item, dict))
    else:
        return []
    result = []
    for index, (name, header) in enumerate(pairs):
        if index >= MAX_HEADERS:
            break
        if not isinstance(name, str) or len(name) > 64:
            continue
        values = header[:MAX_HEADERS - len(result)] if isinstance(header, list) else [header]
        result.extend((name.lower(), item) for item in values)
        if len(result) >= MAX_HEADERS:
            break
    return result


def _cookies(pairs: list[tuple[str, Any]], structured: Any, *, response: bool) -> dict[str, int]:
    result = {"count": 0, "secure": 0, "http_only": 0} if response else {"count": 0}
    if isinstance(structured, list):
        for item in structured[:MAX_COOKIES]:
            if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
                continue
            result["count"] += 1
            if response:
                result["secure"] += item.get("secure") is True
                result["http_only"] += item.get("httpOnly", item.get("http_only")) is True
        if result["count"]:
            return result

    for name, value in pairs:
        if name != ("set-cookie" if response else "cookie") or not isinstance(value, str) or len(value) > MAX_HEADER_VALUE:
            continue
        parts = value.split(";", MAX_COOKIES)
        if response:
            key, equals, _ = parts[0].partition("=")
            if not equals or not key.strip():
                continue
            flags = {part.strip().lower() for part in parts[1:MAX_COOKIES]}
            result["count"] += 1
            result["secure"] += "secure" in flags
            result["http_only"] += "httponly" in flags
        else:
            for part in parts[:MAX_COOKIES]:
                key, equals, _ = part.partition("=")
                result["count"] += bool(equals and key.strip())
                if result["count"] >= MAX_COOKIES:
                    return result
    return result


def _metadata(pairs: list[tuple[str, Any]], cookies: Any, mime: Any, *, response: bool) -> dict[str, Any]:
    types = [_media_type(value) for name, value in pairs if name == "content-type"]
    content_type = None
    if len(types) == 1:
        content_type = types[0]
    elif not types:
        content_type = _media_type(mime)
    return {
        "header_names": sorted({name for name, _ in pairs if name in _HEADER_NAMES}),
        "content_type": content_type,
        "cookies": _cookies(pairs, cookies, response=response),
    }


def _traffic(
    url: str, method: str | None, status: int | None, timestamp: str | None,
    request: dict[str, Any], response: dict[str, Any], *, observation: str = "http_message",
) -> dict[str, Any]:
    return {
        "url": url, "method": method, "status": status, "timestamp": timestamp,
        "observation": observation, "request": request, "response": response,
    }


def _http_record(item: Any, *, har: bool = False) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    request, response = _object(item.get("request")), _object(item.get("response"))
    if har and not request:
        return None
    url = _clean_url(request.get("url", item.get("url")))
    method = _method(request.get("method", item.get("method")))
    if url is None or method is None:
        return None
    return _traffic(
        url, method, _status(response.get("status", item.get("status"))),
        _timestamp(item.get("startedDateTime") if har else item.get("timestamp", item.get("started_at"))),
        _metadata(
            _header_pairs(request.get("headers", item.get("request_headers"))),
            request.get("cookies", item.get("request_cookies")),
            _object(request.get("postData")).get("mimeType", request.get("content_type")),
            response=False,
        ),
        _metadata(
            _header_pairs(response.get("headers", item.get("response_headers"))),
            response.get("cookies", item.get("response_cookies")),
            _object(response.get("content")).get("mimeType", response.get("content_type")),
            response=True,
        ),
    )


def _raw_headers(value: Any) -> tuple[str, list[tuple[str, Any]]] | None:
    if not isinstance(value, str):
        return "", []
    end = _HEADER_END.search(value, 0, MAX_HEADER_BYTES + 4)
    block = value[:end.start()] if end else value
    if len(block) > MAX_HEADER_BYTES or len(block.encode("utf-8", "surrogatepass")) > MAX_HEADER_BYTES:
        return None
    lines = block.rstrip("\r\n").split("\n", MAX_HEADERS + 1)
    if len(lines) > MAX_HEADERS + 1:
        return None
    pairs = []
    for line in lines[1:MAX_HEADERS + 1]:
        if line.startswith((" ", "\t")):
            # A continued field is ambiguous; retain at most its name.
            if pairs:
                pairs[-1] = (pairs[-1][0], None)
            continue
        name, separator, header = line.rstrip("\r").partition(":")
        if separator and name and len(name) <= 64:
            pairs.append((name.lower(), header.strip(" \t")))
    return lines[0].rstrip("\r"), pairs


def _zap_message(item: Any, known_origin: str | None) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    request_block = _raw_headers(item.get("requestHeader"))
    if request_block is None:
        return None
    line, request = request_block
    match = _REQUEST_LINE.fullmatch(line)
    if not match:
        return None
    method = _method(match[1])
    target = match[2]
    # Absolute-form requests establish their own scheme/authority. In
    # origin-form the recorded request line still establishes the path.
    if target.startswith("/") and not target.startswith("//"):
        explicit = _clean_url(item.get("url"))
        base = urlsplit(explicit or known_origin or "")
        host_values = [value for name, value in request if name == "host"]
        if len(host_values) > 1:
            return None
        if host_values:
            host = host_values[0]
            scheme = item.get("scheme", base.scheme)
            if (not isinstance(host, str) or len(host) > 260
                    or any(char in host for char in "/\\@?#") or scheme not in ("http", "https")):
                return None
            origin = _clean_url(f"{scheme}://{host}")
            if not origin or (base.netloc and (base.scheme, base.netloc) != urlsplit(origin)[:2]):
                return None
        elif base.netloc:
            origin = urlunsplit((base.scheme, base.netloc, "", "", ""))
        else:
            return None
        target = origin + target
    url = _clean_url(target)
    if url is None or method is None:
        return None
    line, response = _raw_headers(item.get("responseHeader")) or ("", [])
    status = _STATUS_LINE.fullmatch(line)
    return _traffic(
        url, method, int(status[1]) if status else None, _timestamp(item.get("timestamp")),
        _metadata(request, None, None, response=False),
        _metadata(response, None, None, response=True),
    )


def _discovered_url(item: Any) -> dict[str, Any] | None:
    url = _clean_url(item)
    if url is None:
        return None
    return _traffic(
        url, None, None, None, _metadata([], None, None, response=False),
        _metadata([], None, None, response=True), observation="discovered_url",
    )


def _enum(value: Any, allowed: dict[str, str]) -> str:
    if type(value) is int:
        value = str(value)
    return allowed.get(value.strip().lower(), "unknown") if isinstance(value, str) and len(value) <= 32 else "unknown"


def is_passive_zap_alert(item: dict[str, Any]) -> bool:
    # AlertAPI serializes Alert.Source#getId as sourceid: PASSIVE=3, MANUAL=2.
    # A portable export can instead name the source explicitly.
    named = item.get("source")
    numeric = [item[key] for key in ("sourceid", "sourceId") if key in item]
    if numeric:
        return named in (None, "passive") and all(str(value) == "3" for value in numeric)
    return named == "passive"


def _alert(item: Any, *, zap: bool) -> dict[str, Any] | None:
    if not isinstance(item, dict) or (url := _clean_url(item.get("url"))) is None:
        return None
    rule_id = None
    for field in ("rule_id", "alertRef", "pluginId"):
        candidate = item.get(field)
        if type(candidate) is int:
            candidate = str(candidate)
        if isinstance(candidate, str) and len(candidate) <= 80 and _RULE_ID.fullmatch(candidate):
            rule_id = candidate
            break
    title = item.get("title", item.get("alert", item.get("name")))
    if (not isinstance(title, str) or not title.strip() or len(title) > MAX_ALERT_TITLE
            or any(unicodedata.category(char).startswith("C") for char in title)):
        if rule_id is None:
            return None
        title = "Untitled alert"
    else:
        title = title.strip()
        # A supplied display title can contain a copy of the captured text.
        for field in ("evidence", "attack"):
            evidence = item.get(field)
            if isinstance(evidence, str) and 0 < len(evidence) <= MAX_ALERT_TITLE:
                text = evidence.strip()
                if text == title or (len(text) >= 8 and text in title):
                    title = "Untitled alert"
                    break
    passive = zap and is_passive_zap_alert(item)
    cwe = item.get("cweid")
    cwe = f"CWE-{cwe}" if re.fullmatch(r"[1-9][0-9]{0,5}", str(cwe)) else None
    return {
        "url": url, "method": _method(item.get("method")), "title": title,
        "severity": _enum(item.get("severity", item.get("risk")), _SEVERITY),
        "confidence": _enum(item.get("confidence"), _CONFIDENCE), "rule_id": rule_id,
        "classification": "passive" if passive else "unknown", "cwe": cwe,
    }


class _Import:
    def __init__(self, result: dict[str, Any]) -> None:
        self.result = result
        self.seen: set[str] = set()
        self.remaining = MAX_RECORDS

    def collection(
        self, values: Any, kind: str, path: str, category: str,
        normalize: Callable[[Any], dict[str, Any] | None],
    ) -> None:
        if not isinstance(values, list):
            self.result["warnings"].append(f"{path}: expected an array")
            return
        if len(values) > self.remaining:
            self.result["warnings"].append(f"{path}: record limit exceeded")
        for index, value in enumerate(values[:self.remaining]):
            self.remaining -= 1
            record = normalize(value)
            if record is None:
                self.result["warnings"].append(f"{path}[{index}]: invalid record")
                continue
            encoded = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            identity = hashlib.sha256(f"{category}:{encoded}".encode("ascii")).hexdigest()
            if identity not in self.seen:
                self.seen.add(identity)
                record.update(id=identity, source={"kind": kind, "collection": path, "index": index})
                self.result[category].append(record)

    def document(self, data: Any, kind: str, prefix: str = "") -> None:
        obj = _object(data)
        if kind == "har":
            entries = _object(obj.get("log")).get("entries")
            self.collection(entries, kind, f"{prefix}log.entries", "traffic", lambda item: _http_record(item, har=True))
            return
        if kind == "http" and isinstance(data, list):
            self.collection(data, kind, prefix.rstrip(".") or "$", "traffic", _http_record)
            return
        fields = False
        if kind == "zap":
            origin = _clean_url(obj.get("origin", obj.get("target")))
            if "messages" in obj:
                fields = True
                self.collection(obj["messages"], kind, f"{prefix}messages", "traffic",
                                lambda item: _zap_message(item, origin))
            for field in ("urls", "discovered_urls"):
                if field in obj:
                    fields = True
                    self.collection(obj[field], kind, f"{prefix}{field}", "traffic", _discovered_url)
        elif kind in {"http", "assessment"}:
            for field in (("records", "traffic") if kind == "http" else ("traffic",)):
                if field in obj:
                    fields = True
                    self.collection(obj[field], kind, f"{prefix}{field}", "traffic", _http_record)
        if "alerts" in obj:
            fields = True
            self.collection(obj["alerts"], kind, f"{prefix}alerts", "alerts",
                            lambda item: _alert(item, zap=kind == "zap"))
        if kind == "assessment" and "artifacts" in obj:
            fields = True
            self.artifacts(obj["artifacts"])
        if not fields:
            self.result["warnings"].append(f"{prefix or '$'}: unsupported document shape")

    def artifacts(self, values: Any) -> None:
        if not isinstance(values, list):
            self.result["warnings"].append("artifacts: expected an array")
            return
        if len(values) > MAX_ARTIFACTS:
            self.result["warnings"].append("artifacts: artifact limit exceeded")
        for index, value in enumerate(values[:MAX_ARTIFACTS]):
            artifact = _object(value)
            kind = artifact.get("kind")
            path = f"artifacts[{index}]"
            if kind not in ("har", "zap", "http") or "data" not in artifact:
                self.result["warnings"].append(f"{path}: expected inline HAR, ZAP, or HTTP data")
                continue
            self.document(artifact["data"], kind, f"{path}.data.")


def ingest(raw: bytes, kind: str) -> dict[str, Any]:
    """Return sanitized evidence and diagnostics; invalid data never echoes into warnings."""
    if not isinstance(raw, bytes):
        raise TypeError("raw must be bytes")
    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION, "input_sha256": hashlib.sha256(raw).hexdigest(),
        "traffic": [], "alerts": [], "warnings": [],
    }
    if not isinstance(kind, str) or kind not in _KINDS:
        result["warnings"].append("unsupported input kind")
    elif len(raw) > MAX_INPUT_BYTES:
        result["warnings"].append("input byte limit exceeded")
    else:
        try:
            data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_object,
                              parse_constant=_reject_json, parse_int=_json_int, parse_float=_json_float)
        except (ValueError, RecursionError):
            result["warnings"].append("invalid or unsupported JSON")
            return result
        try:
            _check_json_limits(data)
        except ValueError:
            result["warnings"].append("JSON structural limit exceeded")
            return result
        _Import(result).document(data, kind)
    return result
