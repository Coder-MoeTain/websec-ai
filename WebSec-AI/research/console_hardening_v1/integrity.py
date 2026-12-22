"""HMAC-SHA256 integrity tags for at-rest records (dependency-free).

Where confidentiality (AES-GCM) needs the ``cryptography`` package, integrity
does not: a keyed HMAC over the value and its logical context (``table.column``)
detects tampering and prevents a tag from being replayed onto a different field.
This is authentication, not encryption -- it does not hide the value. It is the
dependency-free half of ARTEX's secrets boundary, independently implemented.
"""

from __future__ import annotations

import hashlib
import hmac
import os

_CONTEXT_ENV = "WEBSEC_INTEGRITY_KEY"
_SCHEME = "websec-hmac-sha256-v1"


def _key(explicit: bytes | None) -> bytes:
    if explicit is not None:
        return explicit
    raw = os.environ.get(_CONTEXT_ENV, "").strip()
    if raw:
        return raw.encode("utf-8")
    # A process-stable default so tags are consistent within a run; operators
    # should set WEBSEC_INTEGRITY_KEY for cross-process verification.
    return b"websec-ai-default-integrity-key-v1"


def integrity_tag(value: str, *, table: str, column: str, key: bytes | None = None) -> str:
    msg = f"{_SCHEME}|{table}.{column}|{value}".encode("utf-8")
    digest = hmac.new(_key(key), msg, hashlib.sha256).hexdigest()
    return f"{_SCHEME}:{table}.{column}:{digest}"


def verify_integrity_tag(
    value: str, tag: str, *, table: str, column: str, key: bytes | None = None
) -> bool:
    expected = integrity_tag(value, table=table, column=column, key=key)
    # Constant-time comparison over the full tag (scheme + context + digest).
    return hmac.compare_digest(expected, str(tag))
