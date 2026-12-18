"""Phase 8.10 — human-approved execution lifecycle tests."""

from __future__ import annotations

import hashlib
from pathlib import Path

from research.finding_recommendation_v1.approval_execution import (
    approve_action,
    build_lab_demo_authorization,
    execute_approved,
    select_tool,
)
from research.finding_recommendation_v1.recommend import analyze_finding
from research.finding_recommendation_v1.store import STORE
from research.scripts.phase8_10_human_approved_execution import REPORT_DIR, run_demo, write_reports
from research.tool_registry_v1.status import WEB_LAB_TARGET

ROOT = Path(__file__).resolve().parents[1]
BASELINE_8_9E = (
    ROOT / "datasets" / "reports" / "practical_validation" / "task_8_9e_frozen_live_eval"
)


def _finding():
    return {
        "finding_id": "cand_8_10_test",
        "alert": "Possible SQL Injection",
        "observation_id": "obs_t",
        "artifact_sha256": "bb" * 32,
        "evidence_refs": ["obs_t", "bb" * 32],
        "scanner_source": "zap_passive_or_active",
        "asset": WEB_LAB_TARGET,
    }


def setup_function():
    STORE.clear()


def teardown_function():
    STORE.clear()


def test_cannot_execute_without_selection_or_approval():
    rec = analyze_finding(_finding(), allow_live_infer=False, persist=True)
    rid = rec["recommendation_id"]
    r1 = execute_approved(rid, mode="DRY_RUN", operator_id="op")
    assert r1["ok"] is False
    assert r1["error"] == "human_selection_required"

    select_tool(rid, selected_tool_id="sqlmap_scan", operator_id="op")
    r2 = execute_approved(rid, mode="DRY_RUN", operator_id="op")
    assert r2["ok"] is False
    assert r2["error"] == "approved_action_required"


def test_llm_cannot_issue_authorization():
    rec = analyze_finding(_finding(), allow_live_infer=False, persist=True)
    rid = rec["recommendation_id"]
    select_tool(rid, selected_tool_id="sqlmap_scan", operator_id="op")
    auth = build_lab_demo_authorization(
        session_id="sess_t",
        operator_id="op",
        tool_ids=["sqlmap_scan"],
    ).model_dump()
    auth["issuer"] = "model"
    out = approve_action(rid, authorization=auth, operator_id="op")
    assert out["ok"] is False
    assert out["error"] == "llm_cannot_issue_authorization"


def test_dry_run_happy_path_no_scanners():
    rec = analyze_finding(_finding(), allow_live_infer=False, persist=True)
    rid = rec["recommendation_id"]
    select_tool(rid, selected_tool_id="echo_probe", operator_id="op")
    auth = build_lab_demo_authorization(
        session_id="sess_t2",
        operator_id="op",
        tool_ids=["echo_probe"],
        allow_real_scanner_execution=False,
    )
    ap = approve_action(rid, authorization=auth, operator_id="op")
    assert ap["ok"] is True
    ex = execute_approved(rid, mode="DRY_RUN", operator_id="op")
    assert ex["ok"] is True
    assert ex["scanners_executed"] is False
    assert ex["execution"]["mode"] == "DRY_RUN"
    updated = STORE.get(rid)
    assert updated["recommendation_status"] == "EXECUTED_DRY_RUN"
    assert updated["human_selection"] is not None
    assert updated["approved_action"] is not None
    assert updated["actual_tool_execution"]["scanners_executed"] is False
    assert updated["is_execution"] is False


def test_live_blocked_without_gate():
    rec = analyze_finding(_finding(), allow_live_infer=False, persist=True)
    rid = rec["recommendation_id"]
    select_tool(rid, selected_tool_id="echo_probe", operator_id="op")
    auth = build_lab_demo_authorization(
        session_id="sess_t3",
        operator_id="op",
        tool_ids=["echo_probe"],
        allow_real_scanner_execution=True,
    )
    approve_action(rid, authorization=auth, operator_id="op")
    live = execute_approved(rid, mode="LIVE", operator_id="op")
    assert live["ok"] is False
    assert live["error"] in {
        "live_scan_gate_closed",
        "live_execution_not_enabled_in_phase8_10_default",
        "authorization_decision_not_allowed_for_live",
    }


def test_phase8_10_demo_and_reports():
    before = None
    per = BASELINE_8_9E / "PER_CASE_RESULTS.jsonl"
    if per.is_file():
        before = hashlib.sha256(per.read_bytes()).hexdigest()
    result = run_demo()
    write_reports(result)
    assert result["positive_path"]["dry_run"]["ok"] is True
    assert result["positive_path"]["dry_run"]["scanners_executed"] is False
    assert result["constraints"]["scanners_executed"] is False
    for name in (
        "EXECUTION_PROTOCOL.md",
        "SAFETY_GATES.md",
        "LIFECYCLE_DEMO.json",
        "REPRODUCIBILITY_MANIFEST.json",
        "PHASE_8_10_COMPLETION_REPORT.md",
    ):
        assert (REPORT_DIR / name).is_file(), name
    if before is not None:
        assert hashlib.sha256(per.read_bytes()).hexdigest() == before
