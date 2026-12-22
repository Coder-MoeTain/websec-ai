"""Secret-free structural features for an HTTP exchange.

An exchange dict (method, url, status, sizes, content types, param names) is
reduced to a fixed-length numeric vector. No value that could carry a secret --
no raw URL, header value, cookie, token or body -- is ever placed in the
vector. Only enums, bucketed magnitudes and salted structural hashes are used.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "OTHER")
_CONTENT_TYPES = ("none", "html", "json", "form", "xml", "text", "binary", "other")
_FEATURE_LEN = 16


def _bucket(n: float) -> float:
    """Log-ish bucket of a magnitude into [0, 1]."""
    import math

    n = max(0.0, float(n))
    return min(1.0, math.log1p(n) / math.log1p(1_000_000.0))


def _status_class(status: int) -> float:
    try:
        return float(int(status) // 100) / 5.0
    except Exception:  # noqa: BLE001
        return 0.0


def _ct_enum(ct: str) -> str:
    c = (ct or "").lower()
    if not c:
        return "none"
    if "json" in c:
        return "json"
    if "html" in c:
        return "html"
    if "x-www-form" in c or "multipart" in c:
        return "form"
    if "xml" in c:
        return "xml"
    if "text" in c:
        return "text"
    if any(b in c for b in ("octet", "image", "pdf", "zip")):
        return "binary"
    return "other"


def _path_template_hash(path: str, salt: str = "websec-jepa-v1") -> float:
    # Collapse numeric/id-like segments so the hash reflects structure, not ids.
    parts = []
    for seg in (path or "/").split("/"):
        if seg.isdigit() or (len(seg) >= 8 and any(ch.isdigit() for ch in seg)):
            parts.append(":id")
        else:
            parts.append(seg[:24])
    template = "/".join(parts)
    digest = hashlib.sha256((salt + "|" + template).encode("utf-8")).digest()
    return int.from_bytes(digest[:4], "big") / 0xFFFFFFFF


@dataclass(frozen=True)
class ExchangeDescriptor:
    method: str
    path_depth: int
    status_class: float
    req_size_bucket: float
    resp_size_bucket: float
    req_ct: str
    resp_ct: str
    has_query: bool
    num_params_bucket: float
    path_hash: float

    def to_vector(self) -> list[float]:
        vec = [0.0] * _FEATURE_LEN
        m = self.method if self.method in _METHODS else "OTHER"
        vec[_METHODS.index(m)] = 1.0  # one-hot in [0..7]
        vec[8] = min(1.0, self.path_depth / 10.0)
        vec[9] = self.status_class
        vec[10] = self.req_size_bucket
        vec[11] = self.resp_size_bucket
        vec[12] = float(_CONTENT_TYPES.index(self.req_ct)) / len(_CONTENT_TYPES)
        vec[13] = float(_CONTENT_TYPES.index(self.resp_ct)) / len(_CONTENT_TYPES)
        vec[14] = 1.0 if self.has_query else 0.0
        vec[15] = self.path_hash
        return vec


def exchange_to_features(exchange: dict[str, Any]) -> ExchangeDescriptor:
    method = str(exchange.get("method") or "GET").upper()
    url = str(exchange.get("url") or exchange.get("path") or "/")
    split = urlsplit(url if "://" in url else f"http://x/{url.lstrip('/')}")
    path = split.path or "/"
    query = split.query or str(exchange.get("query") or "")
    params = exchange.get("params")
    if params is None:
        num_params = len([p for p in query.split("&") if p]) if query else 0
    else:
        try:
            num_params = len(params)
        except TypeError:
            num_params = 0
    return ExchangeDescriptor(
        method=method if method in _METHODS else "OTHER",
        path_depth=len([s for s in path.split("/") if s]),
        status_class=_status_class(exchange.get("status", 0)),
        req_size_bucket=_bucket(exchange.get("req_size", 0)),
        resp_size_bucket=_bucket(exchange.get("resp_size", 0)),
        req_ct=_ct_enum(str(exchange.get("req_content_type") or "")),
        resp_ct=_ct_enum(str(exchange.get("resp_content_type") or "")),
        has_query=bool(query),
        num_params_bucket=min(1.0, num_params / 20.0),
        path_hash=_path_template_hash(path),
    )


_SECRET_SUBSTRINGS = (
    "http://", "https://", "cookie", "token", "authorization", "bearer",
    "password", "secret", "@", "=",
)


def is_secret_free(descriptor: ExchangeDescriptor) -> bool:
    """Guard: the descriptor's vector is numeric and contains no raw strings."""
    vec = descriptor.to_vector()
    if not all(isinstance(x, (int, float)) for x in vec):
        return False
    # The only string fields are bounded enums; confirm they are enum members.
    if descriptor.method not in _METHODS:
        return False
    if descriptor.req_ct not in _CONTENT_TYPES or descriptor.resp_ct not in _CONTENT_TYPES:
        return False
    return True
