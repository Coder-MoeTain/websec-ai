"""Phase 8.9H — independent human-review package tests (no fabricated judgments)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from research.finding_recommendation_review_v1.package import (
    DATA_DIR as DATA_DIR_8_9D,
    assert_blinded_safe,
)
from research.finding_recommendation_review_v1.phase8_9h import (
    DATA_DIR,
    PACKAGE_ID,
    REPORT_DIR,
    build_8_9h_package,
)
from research.finding_recommendation_review_v1.schema import ANNOTATION_SCHEMA

ROOT = Path(__file__).resolve().parents[1]
BASELINE_8_9E = (
    ROOT / "datasets" / "reports" / "practical_validation" / "task_8_9e_frozen_live_eval"
)


def test_8_9h_package_ready_no_fabrication():
    # Snapshot 8.9D responses to ensure immutability
    slot01 = DATA_DIR_8_9D / "reviewer_slots" / "reviewer_slot_01" / "responses.jsonl"
    before_8_9d = slot01.read_bytes() if slot01.is_file() else None
    per_case = BASELINE_8_9E / "PER_CASE_RESULTS.jsonl"
    before_e = hashlib.sha256(per_case.read_bytes()).hexdigest() if per_case.is_file() else None

    pack = build_8_9h_package(write=True)
    m = pack["manifest"]
    assert m["package_id"] == PACKAGE_ID
    assert pack["n_blinded"] >= 40
    assert m["human_validation_claimed"] is False
    assert m["reviews_completed"] is False
    assert m["fabricated_judgments"] is False
    assert m["gold_labels_in_blinded_package"] is False
    assert m["phase8_9d_package_modified"] is False
    assert m["status"] == "AWAITING_INDEPENDENT_HUMAN_REVIEWERS"
    assert m["scanners_executed"] is False
    assert m["gpu_inference_run"] is False

    blinded_path = Path(pack["paths"]["blinded_cases"])
    rows = [json.loads(l) for l in blinded_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(rows) == pack["n_blinded"]
    for row in rows:
        assert_blinded_safe(row)
        for forbidden in ANNOTATION_SCHEMA["forbidden_in_blinded_package"]:
            assert forbidden not in row

    # Empty slots
    for slot in ("reviewer_slot_01", "reviewer_slot_02"):
        resp = DATA_DIR / "reviewer_slots" / slot / "responses.jsonl"
        rrows = [json.loads(l) for l in resp.read_text(encoding="utf-8").splitlines() if l.strip()]
        assert len(rrows) == pack["n_blinded"]
        assert all(r["completed"] is False for r in rrows)
        assert all(r["judgment"] is None for r in rrows)

    assert pack["agreement_8_9h"]["status"] == "INSUFFICIENT_REVIEWER_DATA"
    assert pack["agreement_8_9h"]["n_paired_completed"] == 0
    assert pack["author_consistency_audit"]["is_independent_human_review"] is False
    assert pack["author_consistency_audit"]["human_validation_claimed"] is False

    for name in (
        "REVIEW_PROTOCOL.md",
        "BLINDED_PACKAGE_INDEX.md",
        "REVIEW_STATUS.json",
        "AUTHOR_CONSISTENCY_AUDIT.md",
        "AUTHOR_CONSISTENCY_AUDIT.json",
        "INTER_RATER_AGREEMENT_REPORT.md",
        "INTER_RATER_AGREEMENT.json",
        "INDEPENDENT_HUMAN_REVIEW_REPORT.md",
        "REPRODUCIBILITY_MANIFEST.json",
        "PHASE_8_9H_COMPLETION_REPORT.md",
    ):
        assert (REPORT_DIR / name).is_file(), name

    if before_8_9d is not None:
        assert slot01.read_bytes() == before_8_9d
    if before_e is not None:
        after_e = hashlib.sha256(per_case.read_bytes()).hexdigest()
        assert after_e == before_e
        assert m["baseline_8_9e_per_case_sha256"] == before_e
