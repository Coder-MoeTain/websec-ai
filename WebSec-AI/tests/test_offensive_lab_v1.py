"""Gated lab-only offensive harness: fail-closed safety invariants.

These tests assert that the harness refuses by default and can only ever plan
against the designated lab. No offensive tool is executed (dry-run only).
"""

from __future__ import annotations

import pytest

from research.offensive_lab_v1 import (
    LabAuthorization,
    OffensiveLabHarness,
    offensive_lab_enabled,
)


@pytest.fixture
def enabled(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("WEBSEC_OFFENSIVE_LAB", "1")
    return True


@pytest.fixture
def disabled(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("WEBSEC_OFFENSIVE_LAB", raising=False)
    return True


def _authz(**kw):
    kw.setdefault("operator", "pat")
    kw.setdefault("confirmed", True)
    kw.setdefault("target", "http://127.0.0.1:3000")
    return LabAuthorization(**kw)


def test_disabled_by_default(disabled) -> None:
    assert offensive_lab_enabled() is False
    h = OffensiveLabHarness()
    plan = h.plan("sqlmap", "http://127.0.0.1:3000", authorization=_authz())
    assert plan.ok is False
    assert plan.reason == "offensive_lab_disabled_env"


def test_requires_authorization(enabled) -> None:
    h = OffensiveLabHarness()
    plan = h.plan("nuclei", "http://127.0.0.1:3000", authorization=None)
    assert plan.ok is False and plan.reason == "no_authorization"


def test_unconfirmed_authorization_refused(enabled) -> None:
    h = OffensiveLabHarness()
    plan = h.plan("nuclei", "http://127.0.0.1:3000", authorization=_authz(confirmed=False))
    assert plan.ok is False and plan.reason == "authorization_not_confirmed"


def test_non_lab_target_refused_even_when_enabled(enabled) -> None:
    h = OffensiveLabHarness()
    # Authorization that names an external target is rejected at validate().
    plan = h.plan("sqlmap", "http://10.0.0.5:3000", authorization=_authz(target="http://10.0.0.5:3000"))
    assert plan.ok is False
    assert "lab" in plan.reason


def test_lab_authorization_but_external_call_target_refused(enabled) -> None:
    h = OffensiveLabHarness()
    # Valid lab authorization, but the call target is external -> pin refuses.
    plan = h.plan("sqlmap", "http://evil.example/", authorization=_authz())
    assert plan.ok is False
    assert "target_not_lab" in plan.reason


def test_authorized_lab_plan_is_dry_run(enabled) -> None:
    h = OffensiveLabHarness()
    plan = h.plan("sqlmap", "http://127.0.0.1:3000", authorization=_authz())
    assert plan.ok is True
    assert plan.dry_run is True
    assert plan.argv and plan.argv[0] == "sqlmap"
    assert "127.0.0.1:3000" in " ".join(plan.argv)


def test_unknown_tool_refused(enabled) -> None:
    h = OffensiveLabHarness()
    plan = h.plan("metasploit", "http://127.0.0.1:3000", authorization=_authz())
    assert plan.ok is False and plan.reason == "unknown_tool"


def test_execute_defaults_to_dry_run_without_running(enabled) -> None:
    h = OffensiveLabHarness()
    result = h.execute("nuclei", "http://127.0.0.1:3000", authorization=_authz())
    assert result["ok"] is True
    assert result["ran"] is False
    assert result["reason"] == "dry_run_default"


def test_execute_with_allow_but_tool_absent_runs_nothing(enabled, monkeypatch) -> None:
    import research.offensive_lab_v1.harness as harness_mod

    monkeypatch.setattr(harness_mod.shutil, "which", lambda _b: None)
    h = OffensiveLabHarness()
    result = h.execute("nuclei", "http://127.0.0.1:3000", authorization=_authz(), allow_execute=True)
    assert result["ran"] is False
    assert result["reason"] == "tool_not_installed"


def test_refused_plans_are_audited(enabled) -> None:
    h = OffensiveLabHarness()
    h.plan("sqlmap", "http://evil.example/", authorization=_authz())
    assert any(e["event"] == "plan_refused" for e in h.audit)
