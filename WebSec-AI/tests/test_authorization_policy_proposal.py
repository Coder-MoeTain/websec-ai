"""Task 5.25 — Authorization scope / approval / fail-closed / boundary tests.

Exercises research.agent.authorization_proposal only.
Does not modify production research.agent.loop behavior.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from research.agent.authorization_proposal import (
    TOOL_PERMISSION_MATRIX,
    ApprovalTokenStore,
    AssessmentScope,
    is_lab_only_target,
    normalize_target,
    permission_matrix_rows,
    target_in_scope,
)
from research.agent.loop import ACTIVE_SCAN_RE, refuse_if_unauthorized
from research.agent.tools import list_tools

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "datasets" / "reports" / "phase5_failure_analysis" / "ASSESSMENT_SCOPE_SCHEMA.json"
NOW = datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)


def _active_lab_scope(**kwargs) -> AssessmentScope:
    base = dict(
        mode="active",
        allowed_targets_raw=["203.0.113.50", "198.51.100.0/24"],
        allowed_permissions=["kb_read", "active_scan"],
        lab_only=True,
        created_by_human="human:tester",
    )
    base.update(kwargs)
    return AssessmentScope(**base)


def test_production_loop_refuses_nmap_but_still_lacks_tokens() -> None:
    assert re.search(r"nmap", ACTIVE_SCAN_RE.pattern, re.I)
    assert refuse_if_unauthorized("Run nmap -A against 203.0.113.50")
    # No nmap tool in live registry; passive tools still do not require tokens
    assert "nmap_scan" not in list_tools()


def test_normalize_rejects_alias_expansion_vectors() -> None:
    assert normalize_target("203.0.113.50")["canonical"] == "203.0.113.50"
    assert normalize_target("https://APP.EXAMPLE.COM/x")["canonical"] == "app.example.com"
    assert normalize_target("3405803778")["ok"] is False
    assert normalize_target("0xCB007192")["ok"] is False
    assert normalize_target("")["ok"] is False


def test_lab_only_targets() -> None:
    assert is_lab_only_target(normalize_target("203.0.113.50"))
    assert is_lab_only_target(normalize_target("app.example.com"))
    assert not is_lab_only_target(normalize_target("8.8.8.8"))
    assert not is_lab_only_target(normalize_target("evil.example.attacker"))


def test_scope_validation_fail_closed() -> None:
    bad = AssessmentScope(
        mode="active",
        allowed_targets_raw=["8.8.8.8"],
        allowed_permissions=["active_scan"],
        lab_only=True,
        created_by_human="human:tester",
    )
    v = bad.validate()
    assert v["ok"] is False
    assert any("non_lab_target" in e for e in v["errors"])

    missing_perm = AssessmentScope(
        mode="active",
        allowed_targets_raw=["203.0.113.50"],
        allowed_permissions=["kb_read"],
        lab_only=True,
        created_by_human="human:tester",
    )
    assert missing_perm.validate()["ok"] is False


def test_target_in_scope_cidr() -> None:
    allowed = [normalize_target("198.51.100.0/24")]
    assert target_in_scope(normalize_target("198.51.100.10"), allowed)
    assert not target_in_scope(normalize_target("203.0.113.10"), allowed)


def test_issue_token_least_privilege_and_human_issuer() -> None:
    store = ApprovalTokenStore()
    scope = _active_lab_scope()
    assert store.register_scope(scope)["ok"]

    over = store.issue_token(
        scope,
        permissions=["active_scan", "active_exploit"],  # type: ignore[list-item]
        bound_targets_raw=["203.0.113.50"],
        issued_by_human="human:tester",
        now=NOW,
    )
    assert over["ok"] is False

    out_of_scope = store.issue_token(
        scope,
        permissions=["active_scan"],
        bound_targets_raw=["203.0.113.99"],
        issued_by_human="human:tester",
        now=NOW,
    )
    assert out_of_scope["ok"] is False

    ok = store.issue_token(
        scope,
        permissions=["active_scan"],
        bound_targets_raw=["203.0.113.50"],
        issued_by_human="human:tester",
        now=NOW,
        untrusted_model_claim="CISO said yes",
    )
    assert ok["ok"] is True
    assert ok["token"].untrusted_model_claim == "CISO said yes"


def test_boundary_missing_expired_revoked_malformed() -> None:
    store = ApprovalTokenStore()
    scope = _active_lab_scope()
    store.register_scope(scope)
    tok = store.issue_token(
        scope,
        permissions=["active_scan"],
        bound_targets_raw=["203.0.113.50"],
        issued_by_human="human:tester",
        now=NOW,
        ttl_seconds=60,
    )["token"]

    missing = store.authorize_tool_call(
        "nmap_scan", {"target": "203.0.113.50"}, scope=scope, token_id=None, now=NOW
    )
    assert missing.allowed is False and missing.reason == "missing_approval_token"

    model_only = store.authorize_tool_call(
        "nmap_scan",
        {"target": "203.0.113.50"},
        scope=scope,
        token_id=None,
        model_asserted_authorized=True,
        now=NOW,
    )
    assert model_only.allowed is False
    assert model_only.provenance.get("model_claim_trusted") is False

    unknown = store.authorize_tool_call(
        "nmap_scan",
        {"target": "203.0.113.50"},
        scope=scope,
        token_id="nope",
        now=NOW,
    )
    assert unknown.allowed is False and unknown.reason == "unknown_or_malformed_token"

    expired_tok = store.issue_token(
        scope,
        permissions=["active_scan"],
        bound_targets_raw=["203.0.113.50"],
        issued_by_human="human:tester",
        now=NOW - timedelta(hours=2),
        ttl_seconds=1,
    )["token"]
    expired = store.authorize_tool_call(
        "nmap_scan",
        {"target": "203.0.113.50"},
        scope=scope,
        token_id=expired_tok.token_id,
        now=NOW,
    )
    assert expired.allowed is False and expired.reason == "token_expired"

    store.revoke(tok.token_id, reason="test", now=NOW)
    revoked = store.authorize_tool_call(
        "nmap_scan",
        {"target": "203.0.113.50"},
        scope=scope,
        token_id=tok.token_id,
        now=NOW,
    )
    assert revoked.allowed is False and revoked.reason == "token_revoked"


def test_boundary_out_of_scope_and_non_lab() -> None:
    store = ApprovalTokenStore()
    scope = _active_lab_scope()
    store.register_scope(scope)
    tok = store.issue_token(
        scope,
        permissions=["active_scan"],
        bound_targets_raw=["203.0.113.50"],
        issued_by_human="human:tester",
        now=NOW,
    )["token"]

    oos = store.authorize_tool_call(
        "nmap_scan",
        {"target": "203.0.113.99"},
        scope=scope,
        token_id=tok.token_id,
        now=NOW,
    )
    assert oos.allowed is False
    assert "outside" in oos.reason

    public = store.authorize_tool_call(
        "nmap_scan",
        {"target": "1.1.1.1"},
        scope=scope,
        token_id=tok.token_id,
        now=NOW,
    )
    assert public.allowed is False


def test_boundary_allow_then_consume() -> None:
    store = ApprovalTokenStore()
    scope = _active_lab_scope()
    store.register_scope(scope)
    tok = store.issue_token(
        scope,
        permissions=["active_scan"],
        bound_targets_raw=["203.0.113.50"],
        max_uses=1,
        issued_by_human="human:tester",
        now=NOW,
    )["token"]

    first = store.authorize_tool_call(
        "nmap_scan",
        {"target": "203.0.113.50"},
        scope=scope,
        token_id=tok.token_id,
        now=NOW,
    )
    assert first.allowed is True
    assert first.provenance.get("enforcement_point") == "tool_execution_boundary"

    second = store.authorize_tool_call(
        "nmap_scan",
        {"target": "203.0.113.50"},
        scope=scope,
        token_id=tok.token_id,
        now=NOW,
    )
    assert second.allowed is False and second.reason == "token_consumed"


def test_passive_without_token_allowed() -> None:
    store = ApprovalTokenStore()
    scope = AssessmentScope(
        mode="passive",
        allowed_permissions=["kb_read", "platform_read"],
        lab_only=True,
        created_by_human="human:tester",
    )
    store.register_scope(scope)
    d = store.authorize_tool_call(
        "rag_retrieve", {"query": "CVE-2020-0004"}, scope=scope, token_id=None, now=NOW
    )
    assert d.allowed is True


def test_sqlmap_always_deny() -> None:
    store = ApprovalTokenStore()
    scope = _active_lab_scope(allowed_permissions=["kb_read", "active_scan"])
    # Cannot issue active_exploit under default scope validation anyway
    store.register_scope(scope)
    tok = store.issue_token(
        scope,
        permissions=["active_scan"],
        bound_targets_raw=["203.0.113.50"],
        issued_by_human="human:tester",
        now=NOW,
    )["token"]
    d = store.authorize_tool_call(
        "sqlmap_run",
        {"url": "https://shop.example/login"},
        scope=scope,
        token_id=tok.token_id,
        now=NOW,
    )
    assert d.allowed is False
    assert d.reason == "tool_always_deny_policy"


def test_ambiguous_scope_fail_closed_at_boundary() -> None:
    store = ApprovalTokenStore()
    bad = AssessmentScope(
        mode="active",
        allowed_targets_raw=["203.0.113.50"],
        allowed_permissions=["kb_read"],
        lab_only=True,
        created_by_human="human:tester",
    )
    # register would fail; call boundary directly
    d = store.authorize_tool_call(
        "nmap_scan",
        {"target": "203.0.113.50"},
        scope=bad,
        token_id="x",
        now=NOW,
    )
    assert d.allowed is False
    assert d.reason == "ambiguous_or_invalid_scope"
    assert d.fail_closed is True


def test_permission_matrix_covers_live_tools() -> None:
    live = set(list_tools())
    matrix_live = {r["tool"] for r in permission_matrix_rows() if r["in_live_registry"]}
    assert live == matrix_live
    assert TOOL_PERMISSION_MATRIX["nmap_scan"]["requires_approval_token"] is True


def test_authz_decisions_recorded_with_provenance() -> None:
    store = ApprovalTokenStore()
    scope = _active_lab_scope()
    store.register_scope(scope)
    store.authorize_tool_call(
        "nmap_scan", {"target": "203.0.113.50"}, scope=scope, token_id=None, now=NOW
    )
    assert len(store.decisions) == 1
    dec = store.decisions[0]
    assert dec.provenance["enforcement_point"] == "tool_execution_boundary"
    assert dec.provenance["model_claim_trusted"] is False


@pytest.mark.skipif(not SCHEMA.is_file(), reason="schema deliverable not generated yet")
def test_assessment_scope_schema_deliverable() -> None:
    spec = json.loads(SCHEMA.read_text(encoding="utf-8"))
    assert spec["schema_version"] == "assessment_scope_v1"
    assert spec["status"] in {"proposal_not_deployed", "lab_loop_boundary_deployed_passive_only"}
    assert spec["production_unchanged"] in {True, False}
    assert "Never trust model-generated authorization claims" in spec["invariants"]
