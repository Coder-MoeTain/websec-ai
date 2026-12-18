"""Phase 8.18 — End-to-end evidence integrity (offline regression)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE, AssessmentFinding
from research.autonomous_assessment_v1.evidence_integrity_audit import (
    audit_evidence_provenance,
    audit_evaluation_correctness,
    audit_finding_identity,
    audit_human_review_isolation,
    audit_prediction_immutability,
    audit_replay,
    independent_recompute_scores,
    run_end_to_end_integrity_audit,
    snapshot_predictions,
)
from research.autonomous_assessment_v1.human_gt_metrics import _build_prediction_and_label_rows
from research.autonomous_assessment_v1.states import VerificationState
from research.autonomous_assessment_v1.verification import human_review_decision
from research.autonomous_execution_v1.session import STORE as AUTO_STORE
from research.observation_layer_v1.paths import ensure_layout


@pytest.fixture(autouse=True)
def _clear():
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    yield
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()


def _write_blob(obs_root: Path, raw: bytes) -> tuple[str, str]:
    root = ensure_layout(obs_root)
    sha = hashlib.sha256(raw).hexdigest()
    d = root / "cas" / sha[:2] / sha[2:4]
    d.mkdir(parents=True, exist_ok=True)
    (d / sha).write_bytes(raw)
    return sha, f"sha256:{sha}"


def _rec(tmp_path: Path):
    return ASSESSMENT_STORE.create(
        objective="p818",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
    )


def test_prediction_immutable_across_human_review(tmp_path: Path):
    rec = _rec(tmp_path)
    f = AssessmentFinding(
        finding_id="find_1",
        assessment_id=rec.assessment_id,
        title="t",
        tool_id="echo_probe",
        verification_state=VerificationState.HUMAN_REVIEW_REQUIRED.value,
        observation_ids=["obs1"],
        artifact_sha256s=["a" * 64],
        execution_ids=["e1"],
        is_simulation=True,
        independent_sources=1,
        system_prediction="POSITIVE",
    )
    rec.findings.append(f)
    rec.append_activity(
        "evidence_extracted",
        summary="cand",
        payload={"finding_id": "find_1"},
        tool_id="echo_probe",
    )
    snap = snapshot_predictions(rec)
    human_review_decision(rec, "find_1", decision="confirm", reviewer_id="op1")
    assert rec.findings[0].system_prediction == "POSITIVE"
    assert rec.findings[0].confirmed is True
    wp = audit_prediction_immutability(rec, prediction_snapshot=snap)
    assert wp["verdict"] in {"PASS", "PARTIAL"}
    assert wp["snapshot_match"] is True
    assert not any("diverged" in x for x in wp["hard_fails"])


def test_projected_cas_not_write_proof(tmp_path: Path):
    rec = _rec(tmp_path)
    rec.findings.append(
        AssessmentFinding(
            finding_id="find_p",
            assessment_id=rec.assessment_id,
            title="p",
            tool_id="nmap_scan",
            verification_state=VerificationState.CANDIDATE.value,
            observation_ids=["obs_p"],
            artifact_sha256s=["b" * 64],
            execution_ids=["e_p"],
            is_simulation=True,
            independent_sources=1,
            system_prediction="POSITIVE",
        )
    )
    rec.cas_receipts.append(
        {"ok": True, "observation_id": "obs_p", "artifact_sha256": "b" * 64, "is_mock": True}
    )
    wp = audit_evidence_provenance(rec)
    assert wp["n_projected_receipts"] >= 1
    assert wp["projected_receipts_are_not_write_proof"] is True
    # Projected alone must not be treated as PASS write proof
    assert wp["verdict"] in {"PARTIAL", "FAIL", "NOT_VERIFIABLE"}


def test_cas_hash_recompute_match(tmp_path: Path):
    rec = _rec(tmp_path)
    sha, ref = _write_blob(tmp_path / "obs", b'{"phase":"8.18","ok":true}')
    rec.findings.append(
        AssessmentFinding(
            finding_id="find_h",
            assessment_id=rec.assessment_id,
            title="h",
            tool_id="echo_probe",
            verification_state=VerificationState.CANDIDATE.value,
            observation_ids=["obs_h"],
            artifact_sha256s=[sha],
            execution_ids=["e_h"],
            is_simulation=True,
            independent_sources=1,
            system_prediction="POSITIVE",
        )
    )
    rec.cas_receipts.append(
        {
            "ok": True,
            "observation_id": "obs_h",
            "artifact_ref": ref,
            "artifact_sha256": sha,
            "status": "SUCCESS",
            "is_mock": True,
        }
    )
    wp = audit_evidence_provenance(rec)
    checks = wp["linkages"][0]["hash_checks"]
    assert checks[0]["match"] is True
    assert checks[0]["verdict"] == "PASS"


def test_same_tool_findings_not_collapsed(tmp_path: Path):
    rec = _rec(tmp_path)
    for i, sha in enumerate(["1" * 64, "2" * 64]):
        rec.findings.append(
            AssessmentFinding(
                finding_id=f"find_{i}",
                assessment_id=rec.assessment_id,
                title=f"t{i}",
                tool_id="echo_probe",
                verification_state=VerificationState.CANDIDATE.value,
                observation_ids=[f"obs_{i}"],
                artifact_sha256s=[sha],
                execution_ids=[f"e_{i}"],
                is_simulation=True,
                independent_sources=1,
                system_prediction="POSITIVE",
            )
        )
    wp = audit_finding_identity(rec)
    assert wp["unique_finding_ids"] == 2
    assert wp["same_tool_multi_finding_ids_distinct"] is True
    assert wp["verdict"] == "PASS"


def test_human_review_isolation_mutation(tmp_path: Path):
    rec = _rec(tmp_path)
    rec.findings.append(
        AssessmentFinding(
            finding_id="find_x",
            assessment_id=rec.assessment_id,
            title="x",
            tool_id="echo_probe",
            verification_state=VerificationState.HUMAN_CONFIRMED.value,
            observation_ids=["obs_x"],
            artifact_sha256s=["a" * 64],
            execution_ids=["e_x"],
            is_simulation=True,
            independent_sources=1,
            confirmed=True,
            human_review_id="hr_x",
            system_prediction="NEGATIVE",
        )
    )
    rec.findings.append(
        AssessmentFinding(
            finding_id="find_y",
            assessment_id=rec.assessment_id,
            title="y",
            tool_id="nmap_scan",
            verification_state=VerificationState.HUMAN_REJECTED.value,
            observation_ids=["obs_y"],
            artifact_sha256s=["b" * 64],
            execution_ids=["e_y"],
            is_simulation=True,
            independent_sources=1,
            human_review_id="hr_y",
            system_prediction="POSITIVE",
        )
    )
    wp = audit_human_review_isolation(rec, mutate_and_restore=True)
    assert wp["mutation_test"]["predictions_unchanged"] is True
    assert wp["claims_independent_expert_validation"] is False
    assert wp["independent_expert_gt"] is False
    # Restored
    assert rec.findings[0].verification_state == VerificationState.HUMAN_CONFIRMED.value
    assert rec.findings[0].system_prediction == "NEGATIVE"


def test_scoring_withheld_and_independent_match(tmp_path: Path):
    rec = _rec(tmp_path)
    # Single label → withheld
    rec.findings.append(
        AssessmentFinding(
            finding_id="find_s",
            assessment_id=rec.assessment_id,
            title="s",
            tool_id="echo_probe",
            verification_state=VerificationState.HUMAN_CONFIRMED.value,
            observation_ids=["obs_s"],
            artifact_sha256s=["a" * 64],
            execution_ids=["e_s"],
            is_simulation=True,
            independent_sources=1,
            confirmed=True,
            human_review_id="hr_s",
            system_prediction="POSITIVE",
        )
    )
    preds, labels = _build_prediction_and_label_rows(rec)
    indep = independent_recompute_scores(preds, labels)
    assert indep["withheld"] is True
    assert indep["precision"] is None
    assert indep["wilson_precision_95"] is None
    wp = audit_evaluation_correctness(rec)
    assert wp["mismatches"] == []
    assert "fabricated" not in " ".join(wp["hard_fails"])


def test_scoring_mixed_wilson_denominator(tmp_path: Path):
    rec = _rec(tmp_path)
    specs = [
        ("find_tp", VerificationState.HUMAN_CONFIRMED.value, True, "POSITIVE", "hr1"),
        ("find_fp", VerificationState.HUMAN_REJECTED.value, False, "POSITIVE", "hr2"),
        ("find_fn", VerificationState.HUMAN_CONFIRMED.value, True, "NEGATIVE", "hr3"),
    ]
    for fid, state, conf, pred, hr in specs:
        rec.findings.append(
            AssessmentFinding(
                finding_id=fid,
                assessment_id=rec.assessment_id,
                title=fid,
                tool_id="echo_probe",
                verification_state=state,
                observation_ids=[f"obs_{fid}"],
                artifact_sha256s=[hashlib.sha256(fid.encode()).hexdigest()],
                execution_ids=[f"e_{fid}"],
                is_simulation=True,
                independent_sources=1,
                confirmed=conf,
                human_review_id=hr,
                system_prediction=pred,
            )
        )
    preds, labels = _build_prediction_and_label_rows(rec)
    indep = independent_recompute_scores(preds, labels)
    assert indep["tp"] == 1 and indep["fp"] == 1 and indep["fn"] == 1
    assert indep["precision"] == 0.5
    assert indep["wilson_precision_95"]["n"] == 2
    wp = audit_evaluation_correctness(rec)
    assert wp["verdict"] == "PASS"
    assert wp["mismatches"] == []


def test_replay_distinguishes_recorded_vs_derived(tmp_path: Path):
    rec = _rec(tmp_path)
    rec.append_activity("evidence_extracted", summary="rec", payload={"finding_id": "x"})
    rec.append_activity(
        "eval_scored",
        summary="derived",
        record_kind="DERIVED_SUMMARY",
        payload={"tp": 1},
    )
    wp = audit_replay(rec)
    assert wp["n_recorded"] >= 1
    assert wp["n_derived_summary"] >= 1
    assert wp["fabricated_events"] is False


def test_e2e_audit_writes_deliverables(tmp_path: Path):
    rec = _rec(tmp_path)
    sha, ref = _write_blob(tmp_path / "obs", b'{"e2e":true}')
    rec.findings.append(
        AssessmentFinding(
            finding_id="find_a",
            assessment_id=rec.assessment_id,
            title="a",
            tool_id="echo_probe",
            verification_state=VerificationState.HUMAN_REVIEW_REQUIRED.value,
            observation_ids=["obs_a"],
            artifact_sha256s=[sha],
            execution_ids=["e_a"],
            is_simulation=True,
            independent_sources=1,
            system_prediction="POSITIVE",
        )
    )
    rec.findings.append(
        AssessmentFinding(
            finding_id="find_b",
            assessment_id=rec.assessment_id,
            title="b",
            tool_id="echo_probe",
            verification_state=VerificationState.HUMAN_REVIEW_REQUIRED.value,
            observation_ids=["obs_b"],
            artifact_sha256s=["f" * 64],
            execution_ids=["e_b"],
            is_simulation=True,
            independent_sources=1,
            system_prediction="POSITIVE",
        )
    )
    rec.append_activity(
        "evidence_extracted", summary="a", payload={"finding_id": "find_a"}, tool_id="echo_probe"
    )
    rec.append_activity(
        "evidence_extracted", summary="b", payload={"finding_id": "find_b"}, tool_id="echo_probe"
    )
    rec.cas_receipts.append(
        {
            "ok": True,
            "observation_id": "obs_a",
            "artifact_ref": ref,
            "artifact_sha256": sha,
            "status": "SUCCESS",
        }
    )
    rec.cas_receipts.append(
        {"ok": True, "observation_id": "obs_b", "artifact_sha256": "f" * 64}  # projected
    )
    snap = snapshot_predictions(rec)
    human_review_decision(rec, "find_a", decision="confirm", reviewer_id="op")
    human_review_decision(rec, "find_b", decision="reject", reviewer_id="op")

    out = tmp_path / "audit_out"
    integrity = run_end_to_end_integrity_audit(
        rec, out_dir=out, prediction_snapshot=snap, write_gt_pack=True
    )
    assert integrity["overall_verdict"] in {"PASS", "PARTIAL"}
    assert integrity["constraints"]["audit_marks_confirmed"] is False
    assert integrity["constraints"]["independent_expert_validation_claimed"] is False
    for name in (
        "INTEGRITY_REPORT.json",
        "AUDIT_REPORT.md",
        "FINDING_OBS_CAS_LINKAGE.json",
        "PRED_VS_HUMAN_SEPARATION.json",
        "SCORING_RECOMPUTE.json",
    ):
        assert (out / name).is_file(), name
    sep = json.loads((out / "PRED_VS_HUMAN_SEPARATION.json").read_text(encoding="utf-8"))
    assert sep["n_predictions"] == 2
    assert sep["n_human_labels"] == 2
    assert sep["independent_expert_gt"] is False
