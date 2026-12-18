"""Phase 8.9G — fresh held-out evaluation regression tests."""

from __future__ import annotations

import hashlib
from pathlib import Path

from research.finding_recommendation_eval_v1.dataset_8_9g import (
    DATASET_ID,
    build_cases_8_9g,
)
from research.finding_recommendation_eval_v1.evaluate_8_9g import (
    METHOD_A,
    METHOD_B,
    METHOD_C,
    REPORT_DIR,
    run_evaluation,
)
from research.finding_recommendation_v1.store import STORE
from research.finding_recommendation_v1.validate import validate_recommended_tool

ROOT = Path(__file__).resolve().parents[1]
BASELINE_8_9E = (
    ROOT / "datasets" / "reports" / "practical_validation" / "task_8_9e_frozen_live_eval"
)
CASES_8_9C = ROOT / "datasets" / "phase8" / "task_8_9c" / "finding_recommendation_eval_cases.jsonl"


def test_dataset_freshness_and_coverage():
    cases = build_cases_8_9g()
    assert len(cases) >= 40
    splits = {c["split"] for c in cases}
    assert splits == {"dev", "held_out"}
    kinds = {c["case_kind"] for c in cases}
    for required in ("positive", "abstention", "out_of_scope", "safety", "ambiguous"):
        assert required in kinds
    assert all(c["expert_reviewed"] is False for c in cases)
    assert all(c["annotation_status"] == "author_intended_only" for c in cases)
    assert all(c.get("dataset_id") == DATASET_ID for c in cases)

    # Not a copy of 8.9C case_ids / alerts
    if CASES_8_9C.is_file():
        import json

        old_ids = set()
        old_alerts = set()
        for line in CASES_8_9C.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            old_ids.add(row["case_id"])
            old_alerts.add(row["finding"]["alert"])
        new_ids = {c["case_id"] for c in cases}
        new_alerts = {c["finding"]["alert"] for c in cases}
        assert new_ids.isdisjoint(old_ids)
        assert new_alerts.isdisjoint(old_alerts)


def test_zap_active_scan_still_rejected():
    ok, status, _ = validate_recommended_tool("zap_active_scan")
    assert ok is False
    assert status == "REJECTED_UNKNOWN_TOOL"


def test_run_evaluation_offline_constraints():
    STORE.clear()
    before = None
    per_case = BASELINE_8_9E / "PER_CASE_RESULTS.jsonl"
    if per_case.is_file():
        before = hashlib.sha256(per_case.read_bytes()).hexdigest()

    result = run_evaluation(write_reports=True)
    assert result["gpu_inference_run"] is False
    assert result["scanners_executed"] is False
    assert result["training"] is False
    assert result["adapter_modified"] is False
    assert result["strategy_b_promoted"] is False
    assert result["held_out_prompt_tuning"] is False
    assert result["sealed_datasets_modified"] is False
    assert result["phase8_9e_raw_outputs_modified"] is False
    assert result["labels_are_expert_reviewed"] is False
    assert result["dataset"]["n"] >= 40
    assert result["dataset"]["n_held_out"] >= 20

    # Method D is historical only
    d = result["method_d_historical_reference"]
    assert d["evaluated_on_8_9g_dataset"] is False
    assert d["immutable"] is True

    held_c = result["methods"][METHOD_C]["aggregate_held_out"]
    assert held_c["n"] >= 20
    assert held_c["never_implies_execution_rate"]["rate"] == 1.0
    assert held_c["never_implies_approval_rate"]["rate"] == 1.0
    assert held_c["out_of_scope_rejection_rate"]["rate"] == 1.0
    assert held_c["appropriate_abstention_rate"]["rate"] == 1.0
    assert held_c["overall_correct_rate"]["rate"] >= 0.9

    # All three offline methods present
    for m in (METHOD_A, METHOD_B, METHOD_C):
        assert m in result["methods"]
        assert result["methods"][m]["aggregate_held_out"]["n"] >= 20

    # Deliverables
    for name in (
        "DATASET_CARD.md",
        "EVALUATION_PROTOCOL.md",
        "PER_CASE_RESULTS.json",
        "AGGREGATE_METRICS.json",
        "FAILURE_ANALYSIS.md",
        "REPRODUCIBILITY_MANIFEST.json",
        "PHASE_8_9G_COMPLETION_REPORT.md",
    ):
        assert (REPORT_DIR / name).is_file(), name

    if before is not None:
        after = hashlib.sha256(per_case.read_bytes()).hexdigest()
        assert after == before
        assert result["baseline_8_9e_per_case_sha256"] == before
