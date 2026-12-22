"""Dial-time target pin tests. Only the designated lab is in scope."""

from __future__ import annotations

from research.hardening_v1.target_gate import check_redirect, pin_and_check


def test_lab_target_is_pinned() -> None:
    pin = pin_and_check("http://127.0.0.1:3000/login")
    assert pin.ok is True
    assert pin.host == "127.0.0.1"
    assert pin.port == 3000


def test_bare_lab_host_gets_default_port() -> None:
    pin = pin_and_check("127.0.0.1")
    assert pin.ok is True
    assert pin.port == 3000


def test_non_lab_host_rejected() -> None:
    pin = pin_and_check("http://10.0.0.5:3000/")
    assert pin.ok is False
    assert "designated_lab" in pin.reason


def test_localhost_alias_rejected() -> None:
    # lab_scope deliberately rejects the ``localhost`` alias.
    pin = pin_and_check("http://localhost:3000/")
    assert pin.ok is False


def test_wrong_port_rejected() -> None:
    pin = pin_and_check("http://127.0.0.1:8080/")
    assert pin.ok is False
    assert "port" in pin.reason or "scope" in pin.reason


def test_same_host_path_redirect_allowed() -> None:
    r = check_redirect("http://127.0.0.1:3000/", "/dashboard")
    assert r.ok is True


def test_redirect_to_external_host_refused() -> None:
    r = check_redirect("http://127.0.0.1:3000/", "http://evil.example/steal")
    assert r.ok is False
    assert "redirect" in r.reason


def test_redirect_to_other_port_refused() -> None:
    r = check_redirect("http://127.0.0.1:3000/", "http://127.0.0.1:9000/")
    assert r.ok is False
