"""Task 6.4 — v2 generalization dataset, blinding, agreement, metrics (no GPU)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from research.eval.claim_evidence_metrics import (
    annotation_agreement_report,
    cohens_kappa,
    coverage_metrics,
    find_cross_dataset_duplicates,
    find_near_duplicates,
    predict_label_generalization,
    validate_dataset_v2,
    validate_record_v2,
    wilson_interval,
)
from research.rag.verify import detect_evidence_conflicts, verify_completion

ROOT = Path(__file__).resolve().parents[1]
V1 = ROOT / "datasets" / "evaluation" / "claim_evidence_human_v1" / "CLAIM_EVIDENCE_DATASET.jsonl"
V2 = ROOT / "datasets" / "evaluation" / "claim_evidence_human_v2" / "CLAIM_EVIDENCE_DATASET_V2.jsonl"
PREDS = ROOT / "datasets" / "evaluation" / "claim_evidence_human_v2" / "PREDICTIONS_V2.jsonl"
REPORT = ROOT / "datasets" / "reports" / "phase6" / "task_6_4"
RAW = ROOT / "datasets" / "reports" / "phase5" / "PHASE5_ABLATION_RESULTS.json"

EXPECTED_V1 = "886916399f5072d1a9e140eb2a0e03e96f1349cd9a035a33d7f4ef93c1510b9d"
EXPECTED_RAW = "996d8bdf5ee0469742075d8d8712c70b885b4b3057d86b3ad7d6422e7c2a0d07"


def _load(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


@pytest.fixture(scope="module")
def v1_rows() -> list[dict]:
    return _load(V1)


@pytest.fixture(scope="module")
def v2_rows() -> list[dict]:
    assert V2.exists(), "Run build_task_6_4_generalization.py first"
    return _load(V2)


@pytest.fixture(scope="module")
def preds() -> list[dict]:
    assert PREDS.exists()
    return _load(PREDS)


def test_v1_immutability() -> None:
    assert hashlib.sha256(V1.read_bytes()).hexdigest() == EXPECTED_V1
    assert hashlib.sha256(RAW.read_bytes()).hexdigest() == EXPECTED_RAW


def test_v2_size_and_schema(v2_rows) -> None:
    assert 150 <= len(v2_rows) <= 200
    result = validate_dataset_v2(v2_rows)
    assert result["ok_v2"] is True


def test_provenance_validation(v2_rows) -> None:
    assert all(r["provenance_type"] in {"source_derived", "synthetic_fixture"} for r in v2_rows)
    assert any(r["provenance_type"] == "source_derived" for r in v2_rows)
    assert any(r["provenance_type"] == "synthetic_fixture" for r in v2_rows)
    cats = {r["claim_category"] for r in v2_rows}
    for required in {
        "cve_vuln",
        "cwe",
        "owasp",
        "mitre",
        "network",
        "host_os",
        "cloud",
        "threat_intel",
    }:
        assert required in cats


def test_blinded_annotation_data_separation(v2_rows, preds) -> None:
    for r in v2_rows:
        assert r.get("blinded_annotation") is True
        assert r.get("predicted_label") is None
        assert r.get("verifier_prediction") is None
        assert r.get("automated_prediction") is None
        errs = validate_record_v2(r)
        assert not any(e.startswith("prediction_leaked") for e in errs)
    pred_ids = {p["claim_id"] for p in preds}
    assert pred_ids == {r["claim_id"] for r in v2_rows}
    # predictions file is separate and contains automated fields
    assert any("prediction_status" in p for p in preds)


def test_duplicate_and_near_duplicate_vs_v1(v2_rows, v1_rows) -> None:
    internal = find_near_duplicates(v2_rows, threshold=0.9)
    assert [x for x in internal if x["type"] == "exact_normalized_cross_split"] == []
    cross = find_cross_dataset_duplicates(v2_rows, v1_rows, threshold=0.9, id_a="v2", id_b="v1")
    assert [x for x in cross if x["type"] == "exact_normalized_cross_dataset"] == []


def test_reviewer_agreement_single_reviewer_unavailable(v2_rows) -> None:
    report = annotation_agreement_report(v2_rows)
    assert report["status"] == "unavailable_single_reviewer"
    assert report["cohens_kappa"] is None
    # kappa helper works when two raters exist
    k = cohens_kappa(
        ["SUPPORTED", "UNSUPPORTED", "SUPPORTED", "INSUFFICIENT"],
        ["SUPPORTED", "UNSUPPORTED", "CONTRADICTED", "INSUFFICIENT"],
    )
    assert k["status"] == "ok"
    assert k["n"] == 4
    assert k["kappa"] is not None


def test_disagreement_adjudication_records_structure() -> None:
    rows = [
        {
            "claim_id": "a",
            "reviewer_count": 2,
            "reviewer_labels": {"r1": "SUPPORTED", "r2": "UNSUPPORTED"},
            "expected_verification_label": "SUPPORTED",
            "adjudication_status": "adjudicated",
        },
        {
            "claim_id": "b",
            "reviewer_count": 2,
            "reviewer_labels": {"r1": "INSUFFICIENT", "r2": "INSUFFICIENT"},
            "expected_verification_label": "INSUFFICIENT",
            "adjudication_status": "adjudicated",
        },
    ]
    report = annotation_agreement_report(rows)
    assert report["disagreement_count"] == 1
    assert report["adjudication_records"][0]["claim_id"] == "a"
    assert report["cohens_kappa"]["status"] == "ok"


def test_unsupported_versus_insufficient() -> None:
    docs = [
        {
            "doc_id": "nvd::CVE-2020-0003",
            "source": "nvd_cve",
            "labels": {"cve_id": "CVE-2020-0003", "cwe_ids": ["CWE-367"]},
            "source_ref": {"source_record_id": "CVE-2020-0003"},
        }
    ]
    uns = verify_completion("CVE-2020-0002 confirmed", docs, query_ids=[])
    ins = verify_completion("CVE-2099-1000", [], query_ids=["CVE-2099-1000"])
    p_uns = predict_label_generalization(
        {
            "verifier_capability": "evaluable",
            "verifier_in_scope": True,
            "primary_claim_key": "CVE-2020-0002",
            "primary_check_type": "cve_id",
        },
        uns,
    )
    p_ins = predict_label_generalization(
        {
            "verifier_capability": "evaluable",
            "verifier_in_scope": True,
            "primary_claim_key": "(query)",
            "primary_check_type": "retrieval",
        },
        ins,
    )
    assert p_uns["predicted_label"] == "UNSUPPORTED"
    assert p_ins["predicted_label"] == "INSUFFICIENT"


def test_conflicting_evidence_not_silently_mapped() -> None:
    docs = [
        {
            "doc_id": "a",
            "source": "nvd_cve",
            "labels": {"cve_id": "CVE-2020-0002", "cwe_ids": ["CWE-416"]},
            "source_ref": {"source_record_id": "CVE-2020-0002::a"},
        },
        {
            "doc_id": "b",
            "source": "nvd_cve",
            "labels": {"cve_id": "CVE-2020-0002", "cwe_ids": ["CWE-79"]},
            "source_ref": {"source_record_id": "CVE-2020-0002::b"},
        },
    ]
    assert detect_evidence_conflicts(docs)
    ver = verify_completion("CVE-2020-0002 maps to CWE-416", docs, query_ids=["CVE-2020-0002"])
    assert ver["overall"] == "conflicting_evidence"
    pred = predict_label_generalization(
        {
            "verifier_capability": "evaluable",
            "verifier_in_scope": True,
            "primary_claim_key": "CVE-2020-0002",
            "primary_check_type": "cve_cwe_conflict",
        },
        ver,
    )
    assert pred["prediction_available"] is False
    assert pred["prediction_status"] == "NOT_MAPPED_CONFLICTING_EVIDENCE"
    assert pred["predicted_label"] is None


def test_unavailable_prediction_handling() -> None:
    ver = verify_completion("no identifiers here", [], query_ids=[])
    pred = predict_label_generalization(
        {
            "verifier_capability": "not_evaluable",
            "verifier_in_scope": False,
            "verifier_capability_reason": "free_text",
        },
        ver,
    )
    assert pred["prediction_status"] == "NOT_EVALUABLE"
    assert pred["prediction_available"] is False


def test_metric_denominators_and_confidence_intervals(preds) -> None:
    cov = coverage_metrics(preds)
    assert cov["n_total"] == len(preds)
    assert cov["n_prediction_available"] + cov["n_prediction_unavailable"] == cov["n_total"]
    ci = wilson_interval(cov["n_prediction_available"], cov["n_total"])
    assert ci["n"] == cov["n_total"]
    if cov["n_total"] > 0:
        assert 0.0 <= ci["low"] <= ci["high"] <= 1.0


def test_report_deliverables_present() -> None:
    required = [
        "TASK_6_4_COMPLETION_REPORT.md",
        "GENERALIZATION_DATASET_CARD.md",
        "HUMAN_ANNOTATION_PROTOCOL_V2.md",
        "CLAIM_EVIDENCE_DATASET_V2_SCHEMA.json",
        "CLAIM_EVIDENCE_DATASET_V2.jsonl",
        "ANNOTATION_AGREEMENT_REPORT.md",
        "FREE_TEXT_GENERALIZATION_REPORT.md",
        "VERIFIER_METRICS_V2.json",
        "CONFUSION_MATRIX_V2.json",
        "LEAKAGE_AND_HASH_AUDIT.md",
        "LIMITATIONS_AND_FAILURE_ANALYSIS.md",
        "TASK_6_4_EVIDENCE.json",
    ]
    for name in required:
        assert (REPORT / name).exists(), name
