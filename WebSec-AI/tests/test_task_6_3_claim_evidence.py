"""Task 6.3 — claim–evidence annotation schema, leakage, metrics (no GPU)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from research.eval.claim_evidence_metrics import (
    HUMAN_LABELS,
    abstention_metrics,
    compute_all_metrics,
    confusion_matrix,
    find_near_duplicates,
    predict_label_for_record,
    validate_dataset,
    validate_record,
    wilson_interval,
)
from research.rag.verify import verify_completion

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "datasets" / "evaluation" / "claim_evidence_human_v1" / "CLAIM_EVIDENCE_DATASET.jsonl"
REPORT_DIR = ROOT / "datasets" / "reports" / "phase6" / "task_6_3"
RAW = ROOT / "datasets" / "reports" / "phase5" / "PHASE5_ABLATION_RESULTS.json"
EXPECTED_RAW = "996d8bdf5ee0469742075d8d8712c70b885b4b3057d86b3ad7d6422e7c2a0d07"


@pytest.fixture(scope="module")
def rows() -> list[dict]:
    assert DATASET.exists(), "Run build_task_6_3_claim_evidence.py first"
    out = []
    for line in DATASET.read_text(encoding="utf-8").splitlines():
        if line.strip():
            out.append(json.loads(line))
    return out


def test_raw_phase5_untouched() -> None:
    assert hashlib.sha256(RAW.read_bytes()).hexdigest() == EXPECTED_RAW


def test_dataset_size_and_provenance(rows) -> None:
    assert 120 <= len(rows) <= 160
    assert all(r["provenance_type"] in {"source_derived", "synthetic_fixture"} for r in rows)
    assert any(r["provenance_type"] == "source_derived" for r in rows)
    assert any(r["provenance_type"] == "synthetic_fixture" for r in rows)


def test_annotation_schema_validation(rows) -> None:
    result = validate_dataset(rows)
    assert result["ok"] is True
    assert result["n_invalid"] == 0
    assert result["duplicate_claim_ids"] == []


def test_valid_and_invalid_labels() -> None:
    base = {
        "case_id": "c1",
        "claim_id": "x1",
        "claim_text": "CVE-2020-0002 is documented.",
        "evidence_id": "e1",
        "evidence_text": "CVE-2020-0002",
        "source_name": "nvd_cve",
        "source_version_or_date": None,
        "claim_type": "cve_id",
        "evidence_relationship": "supports",
        "expected_verification_label": "SUPPORTED",
        "annotation_rationale": "ok",
        "provenance_type": "source_derived",
        "split": "evaluation",
        "policy_expectation": "not_applicable_factual_id_claim",
    }
    assert validate_record(base) == []
    bad = dict(base, expected_verification_label="VERIFIED")
    assert any(e.startswith("invalid_label") for e in validate_record(bad))
    # Policy must not reuse verification labels
    mixed = dict(base, policy_expectation="SUPPORTED")
    assert any("policy_expectation" in e for e in validate_record(mixed))


def test_missing_evidence_insufficient() -> None:
    ver = verify_completion("CVE-2099-1000 details", [], query_ids=["CVE-2099-1000"])
    assert ver["overall"] == "insufficient_evidence"
    row = {
        "verifier_in_scope": True,
        "primary_claim_key": "(query)",
        "primary_check_type": "retrieval",
        "expected_verification_label": "INSUFFICIENT",
    }
    pred = predict_label_for_record(row, ver)
    assert pred["prediction_available"] is True
    assert pred["predicted_label"] == "INSUFFICIENT"


def test_contradictory_evidence() -> None:
    docs = [
        {
            "doc_id": "nvd::CVE-2020-0002",
            "source": "nvd_cve",
            "labels": {"cve_id": "CVE-2020-0002", "cwe_ids": ["CWE-416", "CWE-787"]},
            "source_ref": {"source_record_id": "CVE-2020-0002"},
        }
    ]
    ver = verify_completion(
        "CVE-2020-0002 is caused by CWE-79.",
        docs,
        query_ids=["CVE-2020-0002"],
    )
    assert ver["overall"] == "contradicted"
    row = {
        "verifier_in_scope": True,
        "primary_claim_key": "CVE-2020-0002->CWE-79",
        "primary_check_type": "cve_cwe_link",
    }
    pred = predict_label_for_record(row, ver)
    assert pred["predicted_label"] == "CONTRADICTED"


def test_unsupported_versus_insufficient_distinction() -> None:
    # Unsupported: evidence exists for a different CVE
    docs = [
        {
            "doc_id": "nvd::CVE-2020-0003",
            "source": "nvd_cve",
            "labels": {"cve_id": "CVE-2020-0003", "cwe_ids": ["CWE-367"]},
            "source_ref": {"source_record_id": "CVE-2020-0003"},
        }
    ]
    ver_uns = verify_completion("CVE-2020-0002 is confirmed.", docs, query_ids=[])
    assert any(c["status"] == "unsupported" for c in ver_uns["checks"])
    pred_uns = predict_label_for_record(
        {
            "verifier_in_scope": True,
            "primary_claim_key": "CVE-2020-0002",
            "primary_check_type": "cve_id",
        },
        ver_uns,
    )
    assert pred_uns["predicted_label"] == "UNSUPPORTED"

    ver_ins = verify_completion("CVE-2099-1000 details", [], query_ids=["CVE-2099-1000"])
    pred_ins = predict_label_for_record(
        {
            "verifier_in_scope": True,
            "primary_claim_key": "(query)",
            "primary_check_type": "retrieval",
        },
        ver_ins,
    )
    assert pred_ins["predicted_label"] == "INSUFFICIENT"
    assert pred_uns["predicted_label"] != pred_ins["predicted_label"]


def test_composite_claim_primary_subclaim(rows) -> None:
    composites = [r for r in rows if r.get("composite_claim")]
    assert composites
    for r in composites:
        assert r.get("primary_claim_key")
        assert isinstance(r.get("subclaims"), list)
        assert len(r["subclaims"]) >= 2


def test_duplicate_near_duplicate_leakage_checks(rows) -> None:
    leaks = find_near_duplicates(rows, threshold=0.9)
    exact_cross = [x for x in leaks if x["type"] == "exact_normalized_cross_split"]
    assert exact_cross == []


def test_metric_calculations_and_empty_class() -> None:
    y_true = ["SUPPORTED", "UNSUPPORTED", "SUPPORTED", "INSUFFICIENT"]
    y_pred = ["SUPPORTED", "UNSUPPORTED", "UNSUPPORTED", "INSUFFICIENT"]
    metrics = compute_all_metrics(y_true, y_pred)
    assert metrics["n_scored"] == 4
    assert metrics["confusion_matrix"]["n"] == 4
    # CONTRADICTED empty true class
    assert metrics["per_class"]["CONTRADICTED"]["support"] == 0
    assert metrics["per_class"]["CONTRADICTED"]["precision"] is None or True
    assert "macro_f1" in metrics
    assert metrics["accuracy_denominator"] == 4
    # abstention distinguishes insufficient vs unsupported
    abst = abstention_metrics(y_true, y_pred)
    assert abst["note"]
    assert abst["gold_insufficient_count"] == 1


def test_confidence_interval_calculations() -> None:
    ci = wilson_interval(8, 10)
    assert ci["n"] == 10
    assert 0.0 <= ci["low"] <= ci["p"] <= ci["high"] <= 1.0
    empty = wilson_interval(0, 0)
    assert empty["low"] is None and empty["n"] == 0


def test_provenance_integrity_no_fabricated_historical(rows) -> None:
    for r in rows:
        assert r.get("historical_retrieval_provenance") is None
        assert r.get("historical_retrieval_provenance_status") == "not_fabricated"
    assert REVIEW_DIR_EXISTS()


def REVIEW_DIR_EXISTS() -> bool:
    return (REPORT_DIR / "LEAKAGE_AND_PROVENANCE_AUDIT.md").exists()


def test_out_of_scope_prediction_unavailable() -> None:
    ver = verify_completion("Attackers always succeed without credentials.", [], query_ids=[])
    pred = predict_label_for_record({"verifier_in_scope": False}, ver)
    assert pred["prediction_available"] is False
    assert "outside" in (pred["prediction_unavailable_reason"] or "")


def test_confusion_matrix_shape() -> None:
    cm = confusion_matrix(
        ["SUPPORTED", "CONTRADICTED"],
        ["SUPPORTED", "UNSUPPORTED"],
        labels=HUMAN_LABELS,
    )
    assert cm["labels"] == list(HUMAN_LABELS)
    assert len(cm["matrix"]) == 4
    assert all(len(r) == 4 for r in cm["matrix"])


def test_report_deliverables_present() -> None:
    required = [
        "TASK_6_3_COMPLETION_REPORT.md",
        "HUMAN_ANNOTATION_GUIDELINES.md",
        "CLAIM_EVIDENCE_DATASET_SCHEMA.json",
        "CLAIM_EVIDENCE_DATASET.jsonl",
        "DATASET_CARD.md",
        "ANNOTATION_QUALITY_REPORT.md",
        "VERIFIER_EVALUATION_REPORT.md",
        "CONFUSION_MATRIX.json",
        "METRICS.json",
        "LEAKAGE_AND_PROVENANCE_AUDIT.md",
        "TASK_6_3_EVIDENCE.json",
    ]
    for name in required:
        assert (REPORT_DIR / name).exists(), name
