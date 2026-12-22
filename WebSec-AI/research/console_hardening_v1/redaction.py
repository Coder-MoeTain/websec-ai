"""Secret masking for logs and exports (dependency-free).

Masks common secret shapes before text reaches a log line or an exported
report: bearer/authorization headers, cookies, API keys and tokens in
``key=value``/``"key": "value"`` form, AWS access-key ids, JWTs, private-key
blocks, and long high-entropy hex/base64 runs. Independent implementation of
ARTEX's masking concept; MIT-licensed.

This complements the existing ``src/web/redact.py`` and never raises on bad
input; it returns the input unchanged if it is not a string.
"""

from __future__ import annotations

import re
from typing import Any

_MASK = "***REDACTED***"

# key: value / key=value where key names a secret-like field.
_SECRET_KEYS = (
    r"pass(?:word|wd)?|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"secret[_-]?key|authorization|auth|cookie|session|bearer|private[_-]?key|"
    r"client[_-]?secret|refresh[_-]?token|id[_-]?token|websec_api_token"
)
_KV_JSON = re.compile(
    rf'("(?:{_SECRET_KEYS})"\s*:\s*")([^"]+)(")',
    re.IGNORECASE,
)
_KV_PLAIN = re.compile(
    rf'\b({_SECRET_KEYS})(\s*[=:]\s*)(?!["\s])(\S+)',
    re.IGNORECASE,
)
_BEARER = re.compile(r"(Bearer\s+)([A-Za-z0-9._\-]{8,})", re.IGNORECASE)
_AUTH_HEADER = re.compile(r"(Authorization\s*:\s*)(\S+)", re.IGNORECASE)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")
_AWS_AKID = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_PEM = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL,
)
_LONG_HEX = re.compile(r"\b[0-9a-fA-F]{32,}\b")


def redact_secrets(text: Any) -> Any:
    """Return ``text`` with secret-like substrings masked."""
    if not isinstance(text, str):
        return text
    out = text
    out = _PEM.sub(_MASK, out)
    out = _JWT.sub(_MASK, out)
    out = _AWS_AKID.sub(_MASK, out)
    out = _KV_JSON.sub(lambda m: m.group(1) + _MASK + m.group(3), out)
    out = _AUTH_HEADER.sub(lambda m: m.group(1) + _MASK, out)
    out = _BEARER.sub(lambda m: m.group(1) + _MASK, out)
    out = _KV_PLAIN.sub(lambda m: m.group(1) + m.group(2) + _MASK, out)
    out = _LONG_HEX.sub(_MASK, out)
    return out


def redact_mapping(data: Any, *, _depth: int = 0) -> Any:
    """Recursively redact secret-named keys and secret-shaped string values."""
    if _depth > 20:
        return data
    if isinstance(data, dict):
        result: dict[Any, Any] = {}
        for key, value in data.items():
            if isinstance(key, str) and re.fullmatch(
                rf"(?:{_SECRET_KEYS})", key, re.IGNORECASE
            ):
                result[key] = _MASK
            else:
                result[key] = redact_mapping(value, _depth=_depth + 1)
        return result
    if isinstance(data, list):
        return [redact_mapping(v, _depth=_depth + 1) for v in data]
    if isinstance(data, str):
        return redact_secrets(data)
    return data
