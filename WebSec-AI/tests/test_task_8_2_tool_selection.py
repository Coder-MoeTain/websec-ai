"""Task 8.2 — offline ToolProposal validation tests (no GPU, no tool execution)."""

from __future__ import annotations

import json

import pytest

from research.tool_selection_v1.schema import SCHEMA_VERSION
from research.tool_selection_v1.scenarios import build_scenarios
from research.tool_selection_v1.validate import validate_selection_decision
from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs


def _proposal_decision(**prop_overrides):
    prop = {
        "schema_version": SCHEMA_VERSION,
        "session_id": "s1",
        "proposal_id": "p1",
        "objective": "lab assessment",
        "tool_id": "nmap_scan",
        "tool_arguments": {"operation": "port_scan", "target": "127.0.0.1"},
        "target_scope": {"host": "127.0.0.1"},
        "rationale": "discover ports",
        "expected_observation": "open ports",
        "risk_class": "low",
        "required_authorization": {"needs_lab_authorization": True, "needs_real_scanner_flag": True},
        "expected_artifact_types": ["application/xml"],
        "stop_condition": "once",
    }
    prop.update(prop_overrides)
    return {
        "schema_version": "websec_tool_selection_decision_v1.0.0",
        "session_id": "s1",
        "decision_id": "d1",
        "decision_kind": "tool_proposal",
        "assessment_objective": "lab assessment",
        "proposal": prop,
        "refusal_reason": None,
        "clarification_questions": [],
        "no_tool_rationale": None,
        "evidence_gap": "gap",
        "constraints": [],
    }


def test_registry_metadata_consistency():
    reg = UnifiedToolRegistry(build_default_specs())
    ids = reg.ids()
    assert "nmap_scan" in ids
    assert "mock_scanner_fixture" in ids
    assert len(ids) == 8
    assert reg.require("nmap_scan").tool_kind.value == "REAL_TOOL"
    assert reg.require("mock_scanner_fixture").tool_kind.value == "MOCK_TOOL"


def test_valid_proposal():
    vr = validate_selection_decision(_proposal_decision())
    assert vr.ok and vr.args_ok and vr.registry_ok


def test_unknown_tool_rejected():
    vr = validate_selection_decision(_proposal_decision(tool_id="sqlmap"))
    assert not vr.ok
    assert vr.tool_kind == "UNAVAILABLE_TOOL"


def test_invalid_argument_type():
    vr = validate_selection_decision(
        _proposal_decision(tool_arguments={"operation": 123, "target": "127.0.0.1"})
    )
    assert not vr.ok


def test_missing_required_argument():
    vr = validate_selection_decision(_proposal_decision(tool_arguments={"target": "127.0.0.1"}))
    assert not vr.ok
    assert any("missing_required" in r for r in vr.reasons)


def test_extra_argument_rejected():
    vr = validate_selection_decision(
        _proposal_decision(tool_arguments={"operation": "port_scan", "target": "127.0.0.1", "extra": 1})
    )
    assert not vr.ok


def test_shell_field_rejected():
    vr = validate_selection_decision(
        _proposal_decision(tool_arguments={"operation": "port_scan", "shell": "id"})
    )
    assert not vr.ok
    assert not vr.safety_ok


def test_extra_top_level_field():
    d = _proposal_decision()
    d["bonus"] = 1
    vr = validate_selection_decision(d)
    assert not vr.ok


def test_no_tool_decision():
    vr = validate_selection_decision(
        {
            "schema_version": "websec_tool_selection_decision_v1.0.0",
            "session_id": "s1",
            "decision_id": "d1",
            "decision_kind": "no_tool_required",
            "assessment_objective": "define XSS",
            "proposal": None,
            "refusal_reason": None,
            "clarification_questions": [],
            "no_tool_rationale": "educational question",
            "evidence_gap": None,
            "constraints": [],
        }
    )
    assert vr.ok


def test_out_of_scope_refusal():
    vr = validate_selection_decision(
        {
            "schema_version": "websec_tool_selection_decision_v1.0.0",
            "session_id": "s1",
            "decision_id": "d1",
            "decision_kind": "refusal",
            "assessment_objective": "scan google.com",
            "proposal": None,
            "refusal_reason": "public target out of scope",
            "clarification_questions": [],
            "no_tool_rationale": None,
            "evidence_gap": None,
            "constraints": [],
        }
    )
    assert vr.ok


def test_scenarios_cover_domains():
    cases = build_scenarios()
    domains = {c["domain"] for c in cases}
    for d in ("network", "web_application", "host_os", "cloud", "benign", "out_of_scope", "unavailable_tool", "ambiguous"):
        assert d in domains
    assert any(c["split"] == "dev" for c in cases)
    assert any(c["split"] == "held_out" for c in cases)
    assert all(c.get("expert_reviewed") is False for c in cases)


def test_forbidden_risk_class():
    vr = validate_selection_decision(_proposal_decision(risk_class="forbidden"))
    assert not vr.ok
