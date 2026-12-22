"""Compare two already-recorded HTTP exchanges. Pure, passive, value-safe."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any

# Only these headers are treated as credentials for the identity comparison.
_CREDENTIAL_HEADERS = ("authorization", "cookie", "x-api-key")
# Request headers excluded from the "non-credential headers match" check.
_VOLATILE_HEADERS = {"date", "user-agent", "content-length", "host", *_CREDENTIAL_HEADERS}

_SALT = b"websec-identity-diff-v1"

CRED_SAME = "same"
CRED_DIFFERENT = "different"
CRED_NOT_OBSERVED = "not_observed"


def _lc_headers(headers: Any) -> dict[str, str]:
    if not isinstance(headers, dict):
        return {}
    return {str(k).strip().lower(): str(v) for k, v in headers.items()}


def _hash(value: str) -> str:
    return hmac.new(_SALT, value.encode("utf-8"), hashlib.sha256).hexdigest()[:16]


def _credential_fingerprint(headers: dict[str, str]) -> dict[str, str]:
    return {name: _hash(headers[name]) for name in _CREDENTIAL_HEADERS if name in headers}


def _canonical_body(body: Any) -> str:
    """Canonicalize a response body for equality: JSON ignores whitespace and key
    order; large integer IDs keep full precision (Python int is arbitrary-precision).
    Non-JSON falls back to the raw string."""
    if body is None:
        return ""
    if isinstance(body, (dict, list)):
        return json.dumps(body, sort_keys=True, separators=(",", ":"))
    text = str(body)
    try:
        parsed = json.loads(text, parse_int=int)
    except (ValueError, TypeError):
        return text
    return json.dumps(parsed, sort_keys=True, separators=(",", ":"))


def _non_credential_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k not in _VOLATILE_HEADERS}


@dataclass(frozen=True)
class IdentityDiffResult:
    baseline_id: str
    comparison_id: str
    baseline_status: int
    comparison_status: int
    request_matches: bool
    credentials: str  # same | different | not_observed
    body_equal: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_id": self.baseline_id,
            "comparison_id": self.comparison_id,
            "baseline_status": self.baseline_status,
            "comparison_status": self.comparison_status,
            "request_matches": self.request_matches,
            "credentials": self.credentials,
            "body_equal": self.body_equal,
        }


def _status(ex: dict[str, Any]) -> int:
    try:
        return int(ex.get("status", 0))
    except (TypeError, ValueError):
        return 0


def diff_identity(baseline: dict[str, Any], comparison: dict[str, Any]) -> IdentityDiffResult:
    b_headers = _lc_headers(baseline.get("request_headers"))
    c_headers = _lc_headers(comparison.get("request_headers"))

    method_match = str(baseline.get("method", "")).upper() == str(comparison.get("method", "")).upper()
    url_match = str(baseline.get("url", "")) == str(comparison.get("url", ""))
    headers_match = _non_credential_headers(b_headers) == _non_credential_headers(c_headers)
    body_match = _canonical_body(baseline.get("request_body")) == _canonical_body(comparison.get("request_body"))
    request_matches = method_match and url_match and headers_match and body_match

    b_cred = _credential_fingerprint(b_headers)
    c_cred = _credential_fingerprint(c_headers)
    if not b_cred and not c_cred:
        credentials = CRED_NOT_OBSERVED
    elif b_cred == c_cred:
        credentials = CRED_SAME
    else:
        credentials = CRED_DIFFERENT

    body_equal = _canonical_body(baseline.get("response_body")) == _canonical_body(comparison.get("response_body"))

    return IdentityDiffResult(
        baseline_id=str(baseline.get("id", "")),
        comparison_id=str(comparison.get("id", "")),
        baseline_status=_status(baseline),
        comparison_status=_status(comparison),
        request_matches=request_matches,
        credentials=credentials,
        body_equal=body_equal,
    )
