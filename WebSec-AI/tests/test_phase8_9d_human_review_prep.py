"""Phase 8.9D — blinded human-review preparation tests."""

from __future__ import annotations

import json
from pathlib import Path

from research.finding_recommendation_review_v1.agreement import (
    _cohen_kappa,
    compute_agreement_report,
)
from research.finding_recommendation_review_v1.package import (
    DATA_DIR,
    assert_blinded_safe,
    build_review_package,
)
from research.finding_recommendation_review_v1.schema import ANNOTATION_SCHEMA


def test_build_blinded_package_no_gold_leak(tmp_path: Path = None):
    pack = build_review_package(write=True)
    assert pack["n_blinded"] == 29
    assert pack["manifest"]["human_validation_claimed"] is False
    assert pack["manifest"]["fabricated_judgments"] is False
    assert pack["manifest"]["gold_labels_in_blinded_package"] is False
    assert pack["manifest"]["original_dataset_overwritten"] is False

    blinded_path = Path(pack["paths"]["blinded_cases"])
    rows = [json.loads(l) for l in blinded_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(rows) == 29
    for row in rows:
        assert_blinded_safe(row)
        assert "finding_description" in row
        assert "evidence_references" in row
        assert "available_tool_ids" in row
        assert "system_recommended_tool_id" in row or row["system_recommended_tool_id"] is None
        assert "system_abstention" in row
        assert "system_out_of_scope" in row
        assert "evidence_sufficiency" in row
        for forbidden in ANNOTATION_SCHEMA["forbidden_in_blinded_package"]:
            assert forbidden not in row

    # Author labels exist separately and still have gold fields
    author_path = Path(pack["paths"]["author_labels"])
    authors = [json.loads(l) for l in author_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(authors) == 29
    assert all("expected_decision" in a for a in authors)
    assert all(a["visibility"] == "AUTHOR_ONLY_NOT_FOR_REVIEWERS" for a in authors)

    # Two reviewer slots with empty templates
    for slot in ("reviewer_slot_01", "reviewer_slot_02"):
        resp = DATA_DIR / "reviewer_slots" / slot / "responses.jsonl"
        rrows = [json.loads(l) for l in resp.read_text(encoding="utf-8").splitlines() if l.strip()]
        assert len(rrows) == 29
        assert all(r["completed"] is False for r in rrows)
        assert all(r["judgment"] is None for r in rrows)
        assert all(r["assignment_status"] == "UNASSIGNED" for r in rrows)

    # Adjudication separate and pending
    adj = DATA_DIR / "adjudication" / "adjudication.jsonl"
    arows = [json.loads(l) for l in adj.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(arows) == 29
    assert all(a["outcome"] == "PENDING" for a in arows)

    # UI has no gold tokens
    ui = Path(pack["paths"]["reviewer_ui"]).with_name("data.js")
    blob = ui.read_text(encoding="utf-8").lower()
    assert "expected_decision" not in blob
    assert "preferred_tool_ids" not in blob


def test_agreement_insufficient_without_reviews():
    build_review_package(write=True)
    report = compute_agreement_report(write=True)
    assert report["status"] == "INSUFFICIENT_REVIEWER_DATA"
    assert report["human_validation_claimed"] is False
    assert report["n_paired_completed"] == 0
    assert report["cohen_kappa"] is None


def test_cohen_kappa_perfect_and_chance():
    assert _cohen_kappa(["a", "a", "b"], ["a", "a", "b"]) == 1.0
    # Different labels
    k = _cohen_kappa(["a", "b", "a", "b"], ["b", "a", "b", "a"])
    assert k is not None
    assert k < 0  # systematic disagreement


def test_source_8_9c_dataset_untouched():
    src = Path("datasets/phase8/task_8_9c/dataset_manifest.json")
    before = src.read_text(encoding="utf-8")
    build_review_package(write=True)
    after = src.read_text(encoding="utf-8")
    # Manifest content identity (path may differ slightly if regenerated elsewhere — compare sha field)
    b = json.loads(before)
    a = json.loads(after)
    assert a["dataset_id"] == b["dataset_id"]
    assert a["sha256"] == b["sha256"]
    assert a["n"] == 29
