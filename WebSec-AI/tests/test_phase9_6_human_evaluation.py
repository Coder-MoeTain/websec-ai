"""Phase 9.6 — Blinded human evaluation (no GPU, no synthetic labels)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from research.phase8_agent_v1.human_evidence_evaluation import (
    DEFAULT_GPU_DIR,
    DEFAULT_PACKS_DIR,
    NOT_RECORDED,
    build_blinded_case,
    build_review_assignments,
    compute_evaluation_metrics,
    compute_reviewer_agreement,
    rebuild_case_ids_stable,
    run_human_evaluation_pipeline,
    scan_blind_leaks,
    stable_case_id,
    verify_input_integrity,
)


@pytest.fixture(autouse=True)
def _gates_closed(monkeypatch):
    for k in (
        "WEBSEC_MILESTONE_B_INFER",
        "WEBSEC_MILESTONE_A_LIVE",
        "WEBSEC_CC_ALLOW_LIVE_SCAN",
        "WEBSEC_CC_ALLOW_LIVE_INFER",
    ):
        monkeypatch.delenv(k, raising=False)


@pytest.mark.skipif(
    not (DEFAULT_GPU_DIR / "MODEL_ANALYSES.json").is_file(),
    reason="Phase 9.5 GPU artifacts missing",
)
@pytest.mark.skipif(
    not (DEFAULT_PACKS_DIR / "EVIDENCE_CONTEXT_PACKS.json").is_file(),
    reason="Phase 9.5 packs missing",
)
def test_input_integrity_25_packs_raw_cas_identity():
    integrity = verify_input_integrity()
    assert integrity["ok"] is True
    assert integrity["n_packs"] == 25
    assert integrity["n_cas_verified"] == 25
    assert integrity["n_raw_verified"] == 25
    assert integrity["n_schema_valid"] == 19
    assert integrity["n_schema_rejected"] == 6
    assert integrity["frozen_identity"]["ok"] is True
    assert integrity["frozen_identity"]["skipped_hash"] is False
    assert integrity["honesty"]["fabricated_outputs"] is False


def test_stable_case_ids_deterministic():
    a = stable_case_id(
        finding_id="ufind_x",
        artifact_sha256="abc",
        observation_id="obs_1",
    )
    b = stable_case_id(
        finding_id="ufind_x",
        artifact_sha256="abc",
        observation_id="obs_1",
    )
    c = stable_case_id(
        finding_id="ufind_x",
        artifact_sha256="abc",
        observation_id="obs_2",
    )
    assert a == b
    assert a != c
    assert a.startswith("hev_")


@pytest.mark.skipif(
    not (DEFAULT_PACKS_DIR / "EVIDENCE_CONTEXT_PACKS.json").is_file(),
    reason="packs missing",
)
def test_case_ids_stable_across_rebuilds():
    ids1 = rebuild_case_ids_stable()
    ids2 = rebuild_case_ids_stable()
    assert ids1 == ids2
    assert len(ids1) == 25
    assert len(set(ids1)) == 25


def test_blinded_case_hides_model_and_schema_status():
    pack = {
        "finding_id": "ufind_t",
        "cas_verified": True,
        "evidence_ids": {
            "finding_id": "ufind_t",
            "observation_id": "obs_t",
            "artifact_sha256": "aa" * 32,
            "execution_id": "exec_t",
            "scanner_alert_id": "sid",
        },
        "finding_snapshot": {
            "title": "t",
            "tool_id": "nmap_scan",
            "target": "127.0.0.1",
            "severity": "info",
            "detection_type": "open_port",
            "details_compact": "{}",
        },
    }
    analysis_row = {
        "attribution": "MODEL_ANALYSIS",
        "schema_valid": True,
        "analysis": {
            "finding_id": "ufind_t",
            "evidence_summary": "port open",
            "technical_interpretation": "scanner reported",
            "evidence_sufficiency": "PARTIAL",
            "severity_rationale": "info",
            "potential_impact": "unknown",
            "remediation_recommendation": "review",
            "confidence": "low",
            "limitations": ["offline"],
            "evidence_refs": pack["evidence_ids"],
            "human_confirmed": False,
        },
        "provenance": {
            "model_identity": "FROZEN Qwen3.5-9B Base + LoRA",
            "adapter_sha256": "51aec887b9812e5b5b43f0578a839405ca29980c8b84f78bce9245d3a22b7ace",
            "gpu_inference": True,
        },
    }
    raw = '{"finding_id":"ufind_t","evidence_summary":"port open"}'
    case = build_blinded_case(
        pack=pack,
        analysis_row=analysis_row,
        schema_row={"schema_valid": True},
        raw_text=raw,
        raw_meta={"raw_output_sha256": "deadbeef"},
    )
    blob = json.dumps(case)
    assert "FROZEN" not in blob
    assert "Qwen" not in blob
    assert "adapter_sha256" not in blob
    assert "schema_valid" not in blob
    assert "MODEL_ANALYSIS" not in blob
    assert case["model_identity_hidden"] is True
    assert case["schema_status_hidden"] is True
    leak = scan_blind_leaks([case])
    assert leak["ok"] is True


def test_schema_rejected_preserves_raw_and_not_recorded_fields():
    pack = {
        "finding_id": "ufind_r",
        "cas_verified": True,
        "evidence_ids": {
            "finding_id": "ufind_r",
            "observation_id": "obs_r",
            "artifact_sha256": "bb" * 32,
            "execution_id": "exec_r",
            "scanner_alert_id": "sid",
        },
        "finding_snapshot": {"title": "hdr", "tool_id": "zap", "details_compact": "{}"},
    }
    raw = "This finding maps to CWE-693 and CWE-200 without pack support."
    case = build_blinded_case(
        pack=pack,
        analysis_row={"analysis": None, "schema_valid": False},
        schema_row={"schema_valid": False, "schema_reasons": ["unsupported_cwe_attribution:CWE-693"]},
        raw_text=raw,
        raw_meta={"raw_output_sha256": "cafe"},
    )
    assert case["model_output"]["raw_analysis"] == raw
    assert "CWE-693" in case["model_output"]["cwe_mentions_in_raw"]
    assert case["model_output"]["structured_analysis"]["evidence_summary"] == NOT_RECORDED
    blob = json.dumps(case)
    assert "schema_reasons" not in blob
    assert "unsupported_cwe_attribution" not in blob


def test_reviewer_separation_and_min_two_slots():
    cases = [
        {
            "case_id": "hev_1",
            "evidence_context": {"finding_id": "ufind_1"},
        },
        {
            "case_id": "hev_2",
            "evidence_context": {"finding_id": "ufind_2"},
        },
    ]
    asn = build_review_assignments(cases, reviewer_ids=["reviewer_A", "reviewer_B"])
    assert asn["min_reviewers_per_case"] == 2
    for a in asn["assignments"]:
        ids = [s["reviewer_id"] for s in a["reviewer_slots"]]
        assert len(ids) == 2
        assert len(set(ids)) == 2
        assert all(s["status"] == "PENDING" for s in a["reviewer_slots"])
        assert all(s["cannot_see_other_reviewers"] is True for s in a["reviewer_slots"])


def test_empty_labels_metrics_honest():
    cases = [
        {
            "case_id": "hev_a",
            "evidence_context": {"finding_id": "ufind_a"},
        }
    ]
    agreement = compute_reviewer_agreement([])
    assert agreement["awaiting_human_labels"] is True
    assert agreement["cohen_kappa"] is None
    assert agreement["independent_expert_validation_claimed"] is False
    metrics = compute_evaluation_metrics(
        cases=cases,
        schema_by_finding={"ufind_a": True},
        labels=[],
        agreement=agreement,
    )
    assert metrics["all_25"]["awaiting_human_labels"] is True
    assert metrics["all_25"]["classification_metrics_withheld"] is True
    assert metrics["human_evaluation_complete"] is False
    assert metrics["any_finding_confirmed"] is False
    assert metrics["all_25"]["precision"] is None
    assert metrics["all_25"]["recall"] is None
    assert metrics["all_25"]["f1"] is None


def test_agreement_with_paired_labels_no_fabrication_required():
    labels = [
        {
            "case_id": "c1",
            "reviewer_id": "reviewer_A",
            "primary_label": "SUPPORTED",
        },
        {
            "case_id": "c1",
            "reviewer_id": "reviewer_B",
            "primary_label": "SUPPORTED",
        },
        {
            "case_id": "c2",
            "reviewer_id": "reviewer_A",
            "primary_label": "NOT_SUPPORTED",
        },
        {
            "case_id": "c2",
            "reviewer_id": "reviewer_B",
            "primary_label": "SUPPORTED",
        },
    ]
    agr = compute_reviewer_agreement(labels)
    assert agr["n_paired_cases"] == 2
    assert agr["n_agree"] == 1
    assert agr["raw_agreement"] == 0.5
    assert agr["cohen_kappa"] is not None
    assert agr["awaiting_human_labels"] is False


@pytest.mark.skipif(
    not (DEFAULT_GPU_DIR / "MODEL_ANALYSES.json").is_file(),
    reason="Phase 9.5 GPU artifacts missing",
)
def test_pipeline_builds_empty_review_state(tmp_path: Path):
    # Ensure source GPU artifacts untouched by copying check of mtime later
    gpu_status = (DEFAULT_GPU_DIR / "STATUS.md").read_text(encoding="utf-8")
    result = run_human_evaluation_pipeline(out_dir=tmp_path)
    assert result["ok"] is True
    assert result["n_cases"] == 25
    assert result["n_labels_submitted"] == 0
    assert result["human_evaluation_complete"] is False
    assert (tmp_path / "REVIEW_LABELS.jsonl").read_text(encoding="utf-8") == ""
    assert (tmp_path / "ADJUDICATION.jsonl").read_text(encoding="utf-8") == ""
    labels = (tmp_path / "REVIEW_LABELS.jsonl").read_text(encoding="utf-8").strip()
    assert labels == ""
    metrics = json.loads((tmp_path / "EVALUATION_METRICS.json").read_text(encoding="utf-8"))
    assert metrics["human_evaluation_complete"] is False
    assert metrics["implementation_ready"] is True
    manifest = json.loads(
        (tmp_path / "BLINDED_REVIEW_MANIFEST.json").read_text(encoding="utf-8")
    )
    assert manifest["leak_scan"]["ok"] is True
    # Phase 9.5 unchanged
    assert (DEFAULT_GPU_DIR / "STATUS.md").read_text(encoding="utf-8") == gpu_status
    # No env gates opened
    assert os.environ.get("WEBSEC_MILESTONE_B_INFER") in (None, "")
