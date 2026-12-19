"""Production middleware: request IDs, streaming body limits, headers, rate limiting, CORS."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import uuid
from collections import deque
from typing import Any

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from urllib.parse import parse_qs

from src.web.logging_utils import request_id_var
from src.web.redact import redact_absolute_paths


DEFAULT_MAX_BODY = 1_000_000  # 1 MiB
DEFAULT_RATE_WINDOW = 60.0  # seconds
MAX_RATE_IDENTITIES = 4096
_REQUEST_ID = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_RATE_KEY = os.environ.get("WEBSEC_RATE_LIMIT_KEY", "").encode("utf-8") or secrets.token_bytes(32)

SECURITY_CSP = (
    "default-src 'self'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'; "
    "object-src 'none'; "
    "img-src 'self' data:; "
    "font-src 'self' https://fonts.gstatic.com; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "script-src 'self'; "
    "connect-src 'self'; "
    "frame-src 'self'"
)

EMBED_CSP = SECURITY_CSP.replace("frame-ancestors 'none'", "frame-ancestors 'self'")


def _header(scope: Scope, name: str) -> str:
    target = name.lower().encode("latin1")
    for key, value in scope.get("headers") or []:
        if key.lower() == target:
            return value.decode("latin1")
    return ""


def _cookie(scope: Scope, name: str) -> str:
    for part in _header(scope, "cookie").split(";"):
        key, _, value = part.strip().partition("=")
        if key == name and value:
            return value
    return ""


def ensure_request_id(scope: Scope) -> str:
    state = scope.setdefault("state", {})
    if isinstance(state, dict) and state.get("request_id"):
        return str(state["request_id"])
    incoming = _header(scope, "x-request-id").strip()
    request_id = incoming if _REQUEST_ID.fullmatch(incoming) else uuid.uuid4().hex
    if isinstance(state, dict):
        state["request_id"] = request_id
    return request_id


def allow_same_origin_embed(scope: Scope | None) -> bool:
    """Allow Command Center to iframe the research console at /?embed=1 only."""
    if not scope:
        return False
    if (scope.get("path") or "") != "/":
        return False
    query = parse_qs((scope.get("query_string") or b"").decode("latin1"))
    return query.get("embed") == ["1"]


def security_headers(request_id: str, scope: Scope | None = None) -> list[tuple[bytes, bytes]]:
    embed = allow_same_origin_embed(scope)
    pairs = {
        "X-Request-ID": request_id,
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "SAMEORIGIN" if embed else "DENY",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
        "Content-Security-Policy": EMBED_CSP if embed else SECURITY_CSP,
        "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    }
    return [(key.encode("latin1"), value.encode("latin1")) for key, value in pairs.items()]


def apply_security_headers(headers: MutableHeaders, request_id: str, scope: Scope | None = None) -> None:
    for key, value in security_headers(request_id, scope):
        headers[key.decode("latin1")] = value.decode("latin1")


async def send_json(send: Send, status_code: int, payload: dict[str, Any], request_id: str, *, extra_headers: list[tuple[bytes, bytes]] | None = None) -> None:
    body = json.dumps(payload).encode("utf-8")
    headers = security_headers(request_id)
    headers.append((b"content-type", b"application/json"))
    headers.append((b"content-length", str(len(body)).encode("latin1")))
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


def rate_identity(scope: Scope) -> str:
    """HMAC of the full credential or client address. Prefixes are never the key."""
    authorization = _header(scope, "authorization")
    if authorization.lower().startswith("bearer "):
        material = "bearer:" + authorization.split(" ", 1)[1].strip()
    else:
        cookie = _cookie(scope, "websec_session")
        if cookie:
            material = "cookie:" + cookie
        else:
            client = scope.get("client")
            host = client[0] if client else "unknown"
            material = "ip:" + str(host)
    return hmac.new(_RATE_KEY, material.encode("utf-8"), hashlib.sha256).hexdigest()


def _localhost_origin(origin: str) -> bool:
    host = origin.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower()
    return host in {"localhost", "127.0.0.1", "::1"}


def cors_origins() -> list[str]:
    raw = os.environ.get("WEBSEC_CORS_ORIGINS", "").strip()
    if not raw:
        return []
    production = os.environ.get("WEBSEC_ENV", "").strip().lower() in {"production", "prod"}
    origins: list[str] = []
    for part in raw.split(","):
        item = part.strip().rstrip("/")
        if not item or item == "*" or any(char.isspace() for char in item):
            continue
        lowered = item.lower()
        if not (lowered.startswith("https://") or lowered.startswith("http://")):
            continue
        if production and lowered.startswith("http://") and not _localhost_origin(item):
            continue
        origins.append(item)
    return origins


def resolve_rate_limit(limit: int | None = None) -> int:
    """Return the request cap. Zero means the limiter is off."""
    if limit is not None:
        return int(limit)
    raw = os.environ.get("WEBSEC_RATE_LIMIT", "").strip()
    if not raw:
        return 0
    return int(raw)


class RateLimitMiddleware:
    def __init__(self, app: ASGIApp, limit: int | None = None, window_seconds: float | None = None) -> None:
        from src.web.auth import production_mode

        self.app = app
        self.limit = resolve_rate_limit(limit)
        self.login_limit = int(os.environ.get("WEBSEC_AUTH_RATE_LIMIT", "30" if production_mode() else "0"))
        self.window = window_seconds or float(os.environ.get("WEBSEC_RATE_WINDOW_SECONDS", DEFAULT_RATE_WINDOW))
        if self.limit < 0 or self.login_limit < 0 or not 0 < self.window <= 86_400:
            raise ValueError("Invalid request rate limit configuration")
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def prune(self, now: float | None = None) -> None:
        moment = time.monotonic() if now is None else now
        with self._lock:
            self._prune_locked(moment)

    def _prune_locked(self, now: float) -> None:
        stale: list[str] = []
        for key, bucket in self._hits.items():
            while bucket and now - bucket[0] > self.window:
                bucket.popleft()
            if not bucket:
                stale.append(key)
        for key in stale:
            self._hits.pop(key, None)
        if len(self._hits) > MAX_RATE_IDENTITIES:
            ordered = sorted(self._hits.items(), key=lambda item: item[1][-1] if item[1] else 0)
            for key, _bucket in ordered[: len(self._hits) - MAX_RATE_IDENTITIES]:
                self._hits.pop(key, None)

    def allow(self, key: str, now: float | None = None, *, limit: int | None = None) -> bool:
        moment = time.monotonic() if now is None else now
        with self._lock:
            self._prune_locked(moment)
            bucket = self._hits.setdefault(key, deque())
            while bucket and moment - bucket[0] > self.window:
                bucket.popleft()
            if not bucket:
                # Drop empty buckets created for a key that has fully expired.
                pass
            if len(bucket) >= (self.limit if limit is None else limit):
                if not bucket:
                    self._hits.pop(key, None)
                return False
            bucket.append(moment)
            return True

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path") or ""
        if path.startswith("/health") or path.startswith("/static/"):
            await self.app(scope, receive, send)
            return
        request_id = ensure_request_id(scope)
        token = request_id_var.set(request_id)
        try:
            if (scope.get("method") == "POST" and path in {"/api/auth/session", "/api/auth/logout"}
                    and _header(scope, "sec-fetch-site").lower() == "cross-site"):
                await send_json(send, 403, {"error": "cross_site_request", "message": "Cross-site session write refused."},
                                request_id)
                return
            login_blocked = (
                self.login_limit > 0
                and path == "/api/auth/session"
                and scope.get("method") == "POST"
                and not self.allow("login:" + str((scope.get("client") or ("unknown",))[0]), limit=self.login_limit)
            )
            if login_blocked or (self.limit > 0 and not self.allow(rate_identity(scope))):
                await send_json(
                    send,
                    429,
                    {"error": "rate_limited", "message": "Too many requests.", "request_id": request_id},
                    request_id,
                    extra_headers=[(b"retry-after", str(int(self.window)).encode("latin1"))],
                )
                return
            await self.app(scope, receive, send)
        finally:
            request_id_var.reset(token)


class RequestContextMiddleware:
    def __init__(self, app: ASGIApp, max_body_bytes: int | None = None) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes if max_body_bytes is not None else int(os.environ.get("WEBSEC_MAX_BODY_BYTES", DEFAULT_MAX_BODY))

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request_id = ensure_request_id(scope)
        token = request_id_var.set(request_id)
        try:
            declared = _header(scope, "content-length").strip()
            if declared.isdigit() and int(declared) > self.max_body_bytes:
                await send_json(
                    send,
                    413,
                    {"error": "payload_too_large", "message": "Request body exceeds size limit.", "request_id": request_id},
                    request_id,
                )
                return
            buffered, too_large = await _buffer_body(receive, self.max_body_bytes)
            if too_large:
                await send_json(
                    send,
                    413,
                    {"error": "payload_too_large", "message": "Request body exceeds size limit.", "request_id": request_id},
                    request_id,
                )
                return
            replay = _replayer(buffered, receive)
            await self.app(scope, replay, _ResponseBridge(send, scope, request_id))
        finally:
            request_id_var.reset(token)


class _ResponseBridge:
    def __init__(self, send: Send, scope: Scope, request_id: str) -> None:
        self._send = send
        self._scope = scope
        self._request_id = request_id
        self._start: Message | None = None
        self._parts: list[bytes] = []
        self._passthrough = False

    async def __call__(self, message: Message) -> None:
        if message["type"] == "http.response.start":
            headers = MutableHeaders(raw=list(message.get("headers") or []))
            content_type = headers.get("content-type", "")
            # Live event streams must leave the server as each chunk is produced.
            # Buffering them until the stream closes hides the agent's work.
            if "text/event-stream" in content_type.lower():
                self._passthrough = True
                apply_security_headers(headers, self._request_id, self._scope)
                message["headers"] = headers.raw
                await self._send(message)
                return
            self._start = message
            return
        if message["type"] != "http.response.body":
            await self._send(message)
            return
        if self._passthrough:
            await self._send(message)
            return
        self._parts.append(message.get("body") or b"")
        if message.get("more_body"):
            return
        if self._start is None:
            await self._send(message)
            return
        body = b"".join(self._parts)
        headers = MutableHeaders(raw=list(self._start.get("headers") or []))
        path = self._scope.get("path") or ""
        content_type = headers.get("content-type", "")
        if body and "json" in content_type.lower() and (path.startswith("/api") or path.startswith("/health")):
            try:
                payload = json.loads(body)
                body = json.dumps(redact_absolute_paths(payload)).encode("utf-8")
                headers["content-length"] = str(len(body))
            except (json.JSONDecodeError, UnicodeError, TypeError, ValueError):
                pass
        apply_security_headers(headers, self._request_id, self._scope)
        self._start["headers"] = headers.raw
        await self._send(self._start)
        await self._send({"type": "http.response.body", "body": body, "more_body": False})


async def _buffer_body(receive: Receive, limit: int) -> tuple[list[Message], bool]:
    messages: list[Message] = []
    total = 0
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            messages.append(message)
            return messages, False
        if message["type"] != "http.request":
            messages.append(message)
            continue
        chunk = message.get("body") or b""
        total += len(chunk)
        if total > limit:
            return messages, True
        messages.append(message)
        if not message.get("more_body", False):
            return messages, False


def _replayer(messages: list[Message], original: Receive) -> Receive:
    pending = list(messages)

    async def receive() -> Message:
        if pending:
            return pending.pop(0)
        # After the body is replayed, wait on the real connection. A synthetic
        # http.request here makes StreamingResponse.listen_for_disconnect spin
        # and freezes every other request on the event loop.
        return await original()

    return receive
