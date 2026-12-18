"""Phase 8.9E — gated live eval; must block without fabricating GPU auth."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from research.finding_recommendation_live_eval_v1.evaluate import REPORT_DIR, run_live_evaluation
from research.finding_recommendation_live_eval_v1.live_infer import run_frozen_live_case
from research.finding_recommendation_live_eval_v1.preflight import config_id, run_preflight


@pytest.fixture(autouse=True)
def _clear_gpu_auth(monkeypatch):
    monkeypatch.delenv("PHASE89E_FULL_GPU", raising=False)
    monkeypatch.delenv("PHASE89E_USER_APPROVED_CONFIG", raising=False)
    monkeypatch.setenv("WEBSEC_CC_ALLOW_LIVE_INFER", "0")


def test_preflight_adapter_and_blocked_without_auth():
    pf = run_preflight(n_cases=29)
    assert pf["base_present"] is True
    assert pf["adapter_present"] is True
    assert pf["adapter_sha256_match"] is True
    assert pf["strategy_b"]["strategy_b_loaded"] is False
    assert pf["scanner_guard"]["scanners_executable_in_this_task"] is False
    assert pf["silently_enabled_inference"] is False
    assert pf["gpu_authorization"]["approved"] is False
    assert pf["status"] == "BLOCKED_PENDING_GPU_APPROVAL"
    assert len(pf["config_id"]) == 64


def test_live_case_blocked_does_not_fabricate_raw():
    out = run_frozen_live_case(
        {
            "finding_id": "t1",
            "alert": "Possible SQL Injection",
            "observation_id": "obs_1",
            "artifact_sha256": "a" * 64,
            "evidence_refs": ["obs_1", "a" * 64],
        },
        case_id="dev_sql_01",
        allow_live_infer=False,
    )
    assert out["error_status"] == "BLOCKED_PENDING_GPU_APPROVAL"
    assert out["raw_model_completion"] is None
    assert out["raw_model_completion_recorded"] is False
    assert out["inference_mode"] == "BLOCKED_PENDING_GPU_APPROVAL"


def test_run_evaluation_stops_blocked(monkeypatch):
    # Ensure auth remains off
    monkeypatch.delenv("PHASE89E_FULL_GPU", raising=False)
    result = run_live_evaluation(write_reports=True)
    assert result["status"] == "BLOCKED_PENDING_GPU_APPROVAL"
    assert result["gpu_inference_run"] is False
    assert result["silently_enabled_inference"] is False
    assert result["scanners_executed"] is False
    assert result["strategy_b_promoted"] is False

    # Offline comparisons present and separate
    assert "deterministic_baseline" in result["offline_comparison"]
    assert "frozen_offline_policy" in result["offline_comparison"]
    assert "frozen_offline_with_evidence_context" in result["offline_comparison"]
    for block in result["offline_comparison"].values():
        assert block["is_live_frozen_inference"] is False

    live = result["frozen_actual_inference"]
    assert live["is_live_frozen_inference"] is True
    assert live["aggregate_all"].get("all_blocked") is True
    assert live["aggregate_all"].get("metrics_computed") is False

    # Captures: no fabricated raw
    path = REPORT_DIR / "PER_CASE_RESULTS.jsonl"
    assert path.is_file()
    rows = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(rows) == 29
    assert all(r["raw_model_completion"] is None for r in rows)
    assert all(r["raw_model_completion_recorded"] is False for r in rows)
    assert all(r["error_status"] == "BLOCKED_PENDING_GPU_APPROVAL" for r in rows)

    assert (REPORT_DIR / "PHASE_8_9E_COMPLETION_REPORT.md").is_file()
    assert (REPORT_DIR / "PREFLIGHT.json").is_file()


def test_config_id_stable_for_approval_card():
    a = config_id(n_cases=29)
    b = config_id(n_cases=29)
    assert a == b
