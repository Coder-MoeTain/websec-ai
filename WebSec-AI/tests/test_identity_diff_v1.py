"""identity-diff: value-safe credential compare, passive, advisory-only."""

from __future__ import annotations

from research.identity_diff_v1 import classify, diff_identity
from research.identity_diff_v1.signal import SIGNAL_NONE, SIGNAL_POSSIBLE_AUTHZ


def _ex(eid, status, cred=None, body=None, method="GET", url="http://127.0.0.1:3000/item/1"):
    headers = {"Accept": "application/json"}
    if cred is not None:
        headers["Authorization"] = cred
    return {
        "id": eid, "method": method, "url": url, "status": status,
        "request_headers": headers, "request_body": "", "response_body": body,
    }


def test_same_credentials() -> None:
    r = diff_identity(_ex("a", 200, "Bearer TOK1"), _ex("b", 200, "Bearer TOK1"))
    assert r.credentials == "same"


def test_different_credentials() -> None:
    r = diff_identity(_ex("a", 200, "Bearer TOK1"), _ex("b", 200, "Bearer TOK2"))
    assert r.credentials == "different"


def test_not_observed_when_no_credentials() -> None:
    r = diff_identity(_ex("a", 200, None), _ex("b", 200, None))
    assert r.credentials == "not_observed"


def test_credential_values_never_in_output() -> None:
    r = diff_identity(_ex("a", 200, "Bearer SUPERSECRET"), _ex("b", 200, "Bearer OTHERSECRET"))
    blob = str(r.to_dict())
    assert "SUPERSECRET" not in blob and "OTHERSECRET" not in blob


def test_body_equal_ignores_whitespace_and_key_order() -> None:
    a = _ex("a", 200, "Bearer T1", body='{"a":1, "b":2}')
    b = _ex("b", 200, "Bearer T2", body='{"b":2,"a":1}')
    assert diff_identity(a, b).body_equal is True


def test_large_int_precision_preserved() -> None:
    big = 123456789012345678901234567890
    a = _ex("a", 200, "Bearer T1", body=f'{{"id":{big}}}')
    b = _ex("b", 200, "Bearer T2", body=f'{{"id":{big}}}')
    assert diff_identity(a, b).body_equal is True
    c = _ex("c", 200, "Bearer T2", body=f'{{"id":{big + 1}}}')
    assert diff_identity(a, c).body_equal is False


def test_request_matches_ignores_credential_headers() -> None:
    r = diff_identity(_ex("a", 200, "Bearer T1"), _ex("b", 200, "Bearer T2"))
    assert r.request_matches is True  # differ only by credentials


def test_request_mismatch_on_different_url() -> None:
    a = _ex("a", 200, "Bearer T1", url="http://127.0.0.1:3000/item/1")
    b = _ex("b", 200, "Bearer T2", url="http://127.0.0.1:3000/item/2")
    assert diff_identity(a, b).request_matches is False


def test_classify_flags_possible_authz_as_advisory() -> None:
    a = _ex("a", 200, "Bearer OWNER", body='{"secret":"x"}')
    b = _ex("b", 200, "Bearer OTHER", body='{"secret":"x"}')
    sig = classify(diff_identity(a, b))
    assert sig.signal == SIGNAL_POSSIBLE_AUTHZ
    assert sig.human_confirmed is False
    assert sig.status == "needs_human_confirmation"


def test_classify_no_signal_when_bodies_differ() -> None:
    a = _ex("a", 200, "Bearer OWNER", body='{"secret":"owner"}')
    b = _ex("b", 403, "Bearer OTHER", body='{"error":"forbidden"}')
    sig = classify(diff_identity(a, b))
    assert sig.signal == SIGNAL_NONE


def test_no_network_imports() -> None:
    # Passive guarantee: the package source must contain no network clients.
    import pathlib

    import research.identity_diff_v1 as pkg

    pkg_dir = pathlib.Path(pkg.__file__).parent
    banned = ("import requests", "import httpx", "import socket", "urllib.request", "aiohttp")
    for py in pkg_dir.glob("*.py"):
        text = py.read_text(encoding="utf-8")
        for token in banned:
            assert token not in text, f"{py.name} imports network client: {token}"
