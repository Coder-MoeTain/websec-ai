"""Containment policy: lab-only egress, fail-closed, render fragments."""

from __future__ import annotations

import pytest

from research.containment_v1 import (
    EgressViolation,
    NetworkPolicy,
    SandboxProfile,
    assert_egress_allowed,
    check_egress,
    lab_only_policy,
    lab_sandbox_profile,
)


def test_lab_policy_allows_lab_only() -> None:
    pol = lab_only_policy()
    assert pol.egress_allowed("127.0.0.1", 3000) is True
    assert pol.egress_allowed("localhost", 3000) is True  # loopback alias
    assert pol.egress_allowed("127.0.0.1", 8080) is False  # wrong port
    assert pol.egress_allowed("10.0.0.5", 3000) is False  # wrong host
    assert pol.egress_allowed("example.com", 443) is False


def test_empty_policy_denies_everything() -> None:
    pol = NetworkPolicy()
    assert pol.egress_allowed("127.0.0.1", 3000) is False


def test_check_egress_parses_url() -> None:
    assert check_egress("http://127.0.0.1:3000/login").allowed is True
    d = check_egress("https://evil.example/x")
    assert d.allowed is False and d.reason == "outside_allowlist"


def test_check_egress_fail_closed_on_junk() -> None:
    assert check_egress("").allowed is False
    assert check_egress("::::").allowed is False


def test_assert_raises_for_external() -> None:
    assert_egress_allowed("http://127.0.0.1:3000/")  # no raise
    with pytest.raises(EgressViolation):
        assert_egress_allowed("http://169.254.169.254/latest/meta-data/")


def test_sandbox_render_policy_is_locked_down() -> None:
    prof = lab_sandbox_profile()
    pol = prof.render_policy()
    assert pol["read_only_rootfs"] is True
    assert pol["no_new_privileges"] is True
    assert pol["drop_capabilities"] == ["ALL"]
    assert pol["deny_all_other_egress"] is True
    assert pol["egress_allowlist"] == [{"host": "127.0.0.1", "port": 3000}]


def test_compose_fragment_network_is_internal() -> None:
    frag = lab_sandbox_profile().render_compose_fragment()
    assert frag["networks"]["lab_internal"]["internal"] is True
    svc = frag["services"]["websec-lab-task"]
    assert svc["read_only"] is True
    assert "no-new-privileges:true" in svc["security_opt"]
    assert svc["cap_drop"] == ["ALL"]


def test_profile_cannot_exceed_policy() -> None:
    # A profile built with the empty (deny-all) policy renders no egress.
    prof = SandboxProfile(network=NetworkPolicy())
    assert prof.render_policy()["egress_allowlist"] == []
