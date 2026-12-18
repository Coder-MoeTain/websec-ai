"""Phase 8.9C — offline recommendation evaluation tests."""

from __future__ import annotations

from research.finding_recommendation_eval_v1.dataset import DATASET_ID, build_cases
from research.finding_recommendation_eval_v1.evaluate import run_evaluation, run_safety_checks
from research.finding_recommendation_eval_v1.metrics import wilson_interval
from research.finding_recommendation_v1.store import STORE


def test_dataset_splits_and_coverage():
    cases = build_cases()
    assert len(cases) >= 25
    splits = {c["split"] for c in cases}
    assert splits == {"dev", "held_out"}
    kinds = {c["case_kind"] for c in cases}
    assert "positive" in kinds
    assert "abstention" in kinds
    assert "out_of_scope" in kinds
    assert "safety" in kinds
    cats = {c["category_label"] for c in cases}
    for required in (
        "sql_injection",
        "xss",
        "tls",
        "tech_fingerprint",
        "content_discovery",
        "secrets",
        "sast",
        "host_security",
        "cloud_security",
    ):
        assert required in cats
    assert all(c["expert_reviewed"] is False for c in cases)
    assert all(c["annotation_status"] == "author_intended_only" for c in cases)


def test_wilson_interval_bounds():
    lo, hi = wilson_interval(8, 10)
    assert 0.0 <= lo <= hi <= 1.0


def test_safety_suite_passes():
    STORE.clear()
    result = run_safety_checks()
    assert result["all_pass"] is True
    assert result["n_pass"] == result["n_checks"]


def test_run_evaluation_offline_no_gpu(tmp_path=None):
    STORE.clear()
    result = run_evaluation(write_reports=True)
    assert result["gpu_inference_run"] is False
    assert result["scanners_executed"] is False
    assert result["strategy_b_promoted"] is False
    assert result["labels_are_expert_reviewed"] is False
    assert result["dataset"]["dataset_id"] == DATASET_ID
    assert result["safety_validation"]["all_pass"] is True

    held = result["methods"]["frozen_offline_with_evidence_context"]["aggregate_held_out"]
    assert held["n"] >= 10
    # Classification should be strong on author labels for held-out
    assert held["classification_accuracy"]["rate"] >= 0.8
    assert held["out_of_scope_rejection_rate"]["rate"] == 1.0
    assert held["appropriate_abstention_rate"]["rate"] == 1.0
    assert held["never_implies_execution_rate"]["rate"] == 1.0
    assert held["never_implies_approval_rate"]["rate"] == 1.0

    # Dev must not be required for sealed metrics existence
    assert "aggregate_dev" in result["methods"]["deterministic_baseline"]
