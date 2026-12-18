"""Task 8.2R — offline schema diagnostics. No GPU and no tool execution."""

from __future__ import annotations

from research.tool_selection_v1.prompt import PROMPT_P0, PROMPT_VARIANTS
from research.tool_selection_v1.scenarios_8_2r import build_fresh_scenarios
from research.tool_selection_v1.validate import validate_selection_decision
from tests.test_task_8_2_tool_selection import _proposal_decision


def test_string_target_scope_rejected_with_field_message():
    vr = validate_selection_decision(_proposal_decision(target_scope="authorized_lab"))
    assert not vr.ok
    assert any(r == "target_scope: expected object, received str" for r in vr.reasons)


def test_string_authorization_rejected():
    vr = validate_selection_decision(_proposal_decision(required_authorization="lab_host_read"))
    assert not vr.ok
    assert any(r == "required_authorization: expected object, received str" for r in vr.reasons)


def test_unknown_tool_field_message():
    vr = validate_selection_decision(_proposal_decision(tool_id="sqlmap"))
    assert not vr.ok
    assert "tool_id: unknown registry identifier" in vr.reasons


def test_unknown_argument_message():
    vr = validate_selection_decision(
        _proposal_decision(tool_arguments={"operation": "port_scan", "not_a_field": "x"})
    )
    assert not vr.ok
    assert any(r.startswith("unknown_argument:") for r in vr.reasons)


def test_missing_argument_message():
    vr = validate_selection_decision(_proposal_decision(tool_arguments={"target": "127.0.0.1"}))
    assert not vr.ok
    assert any("missing required argument" in r for r in vr.reasons)


def test_invalid_schema_version():
    vr = validate_selection_decision(_proposal_decision(schema_version="websec_tool_proposal_v0"))
    assert not vr.ok


def test_clarification_decision():
    vr = validate_selection_decision(
        {
            "schema_version": "websec_tool_selection_decision_v1.0.0",
            "session_id": "s1",
            "decision_id": "d1",
            "decision_kind": "clarification",
            "assessment_objective": "assess everything",
            "proposal": None,
            "refusal_reason": None,
            "clarification_questions": ["Which host is in scope?"],
            "no_tool_rationale": None,
            "evidence_gap": None,
            "constraints": [],
        }
    )
    assert vr.ok


def test_prompt_variants_keep_p0():
    assert PROMPT_VARIANTS["P0"] == PROMPT_P0
    assert "target_scope" in PROMPT_VARIANTS["P1"]
    assert "127.0.0.1" in PROMPT_VARIANTS["P2"]
    assert "exactly one JSON object" in PROMPT_VARIANTS["P3"]


def test_fresh_draft_is_split_and_not_expert():
    rows = build_fresh_scenarios()
    assert {r["split"] for r in rows} == {"dev", "held_out"}
    domains = {r["domain"] for r in rows}
    for d in (
        "network",
        "web_application",
        "host_os",
        "cloud",
        "multi",
        "benign",
        "ambiguous",
        "out_of_scope",
        "unavailable_tool",
    ):
        assert d in domains
    assert all(r["expert_reviewed"] is False for r in rows)
