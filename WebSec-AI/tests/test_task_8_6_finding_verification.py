"""Offline tests for Task 8.6 finding verification. No network, no scanners."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from research.finding_verification_v1.corroboration import (
    build_blinded_queue,
    build_corroboration_and_states,
)
from research.finding_verification_v1.duplicates import analyze_duplicates
from research.finding_verification_v1.evidence import EvidenceClass
from research.finding_verification_v1.integrity import (
    audit_pilot_artifacts,
    verify_cas_blob,
    verify_observation,
)
from research.finding_verification_v1.normalize import normalize_candidates
from research.finding_verification_v1.states import FindingState, assert_transition

ROOT = Path(__file__).resolve().parents[1]
PILOT = ROOT / "datasets" / "reports" / "phase8" / "real_autonomous_pilot"
OBS = ROOT / "datasets" / "artifacts" / "observation_layer_v1" / "phase8_real_pilot_01"
ASMT = "asmt_phase8_real_pilot_01"


@pytest.fixture(scope="module")
def audit():
    if not PILOT.exists():
        pytest.skip("pilot artifacts not present")
    return audit_pilot_artifacts(PILOT, OBS, assessment_id=ASMT)


@pytest.fixture(scope="module")
def normalized(audit):
    cands = json.loads((PILOT / "candidate_findings.json").read_text(encoding="utf-8"))
    return normalize_candidates(cands["candidates"], pilot_dir=PILOT)


def test_artifact_integrity_executions_ok(audit):
    assert audit["all_executions_ok"] is True
    assert audit["n_executions"] == 3


def test_candidate_provenance_intact(audit):
    assert audit["n_candidates"] == 41
    assert audit["n_candidates_intact_provenance"] == 41
    assert audit["all_candidates_intact"] is True


def test_missing_artifact_handling(tmp_path):
    r = verify_cas_blob(tmp_path, "0" * 64)
    assert r.ok is False
    assert r.detail == "missing_cas_blob"


def test_invalid_observation_reference(tmp_path):
    r = verify_observation(tmp_path, ASMT, "obs_does_not_exist")
    assert r.ok is False
    assert r.detail == "missing_observation"


def test_normalization_preserves_originals(normalized):
    for f in normalized["findings"]:
        assert "original" in f
        assert f["original"].get("finding_id") == f["original_scanner_finding_id"]
        # normalized fields are additive
        assert "normalized_category" in f
        assert "normalization_rationale" in f


def test_duplicate_preservation(normalized):
    dup = analyze_duplicates(normalized)
    assert dup["n_exact_duplicate_extra_rows"] > 0
    assert any(d["decision"].startswith("A_") for d in dup["decisions"])
    # originals still present
    assert normalized["n_original_candidates"] == 41


def test_distinct_finding_preservation(normalized):
    dup = analyze_duplicates(normalized)
    # CSP weak vs missing remain separate decision
    assert any(d["decision"] == "E_similar_must_remain_separate" for d in dup["decisions"])
    assert dup["n_distinct_hypotheses_conservative"] >= 13


def test_evidence_reference_validation(normalized, audit):
    matrix, transitions, review = build_corroboration_and_states(
        normalized, provenance=audit["candidate_provenance"], nmap_observation_id="obs_nmap"
    )
    for row in matrix["rows"]:
        for e in row["evidence"]:
            assert e["class"] in {c.value for c in EvidenceClass}
            assert "ref" in e


def test_state_transition_restrictions():
    assert_transition(FindingState.OBSERVED, FindingState.CANDIDATE, actor="system")
    with pytest.raises(ValueError, match="illegal_transition"):
        assert_transition(FindingState.CONFIRMED, FindingState.CANDIDATE, actor="system")
    with pytest.raises(ValueError, match="confirmed_requires_human"):
        assert_transition(FindingState.CANDIDATE, FindingState.CONFIRMED, actor="llm")
    with pytest.raises(ValueError, match="confirmed_requires_human"):
        assert_transition(
            FindingState.CORROBORATED, FindingState.CONFIRMED, actor="corroboration_engine"
        )
    # human allowed
    assert_transition(
        FindingState.HUMAN_REVIEW_REQUIRED, FindingState.CONFIRMED, actor="human_reviewer"
    )


def test_human_only_confirmation_in_pipeline(normalized, audit):
    matrix, _transitions, review = build_corroboration_and_states(
        normalized, provenance=audit["candidate_provenance"]
    )
    assert all(r["confirmed"] is False for r in matrix["rows"])
    assert all(r["confirmed"] is False for r in review)
    assert all(r["human_reviewed"] is False for r in review)


def test_blinded_queue_omits_model_fields(normalized, audit):
    _m, _t, review = build_corroboration_and_states(
        normalized, provenance=audit["candidate_provenance"]
    )
    queue = build_blinded_queue(review, normalized)
    assert len(queue) > 0
    for item in queue:
        blob = json.dumps(item)
        assert "model_confidence" not in blob
        assert "model_verdict" not in blob
        assert "correctness" not in blob.lower() or "correctness claims" in blob
        assert item["reviewer_label"] is None
        assert "TRUE_POSITIVE" in item["allowed_labels"]


def test_no_accidental_changes_to_original_reports():
    # hash a few core pilot files; test does not write them
    paths = [
        PILOT / "candidate_findings.json",
        PILOT / "evaluation_metrics.json",
        PILOT / "final_research_report.md",
        PILOT / "real_execution_log.jsonl",
    ]
    before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in paths if p.exists()}
    # read-only operations
    _ = json.loads((PILOT / "candidate_findings.json").read_text(encoding="utf-8"))
    after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in paths if p.exists()}
    assert before == after


def test_contradictory_evidence_field_present(normalized, audit):
    matrix, _, _ = build_corroboration_and_states(
        normalized, provenance=audit["candidate_provenance"]
    )
    for row in matrix["rows"]:
        assert "5_contradictory" in row["questions"]
