"""Phase 8.19 — Independent Human Review Workflow (offline)."""

from __future__ import annotations

from pathlib import Path

import pytest

from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE, AssessmentFinding
from research.autonomous_assessment_v1.independent_human_review import (
    MIN_INDEPENDENT_REVIEWERS,
    analyze_reviewer_agreement,
    assign_independent_reviewers,
    build_blinded_independent_package,
    record_evidence_based_label,
    run_independent_human_review_workflow,
)
from research.autonomous_assessment_v1.states import VerificationState
from research.autonomous_execution_v1.session import STORE as AUTO_STORE


@pytest.fixture(autouse=True)
def _clear():
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    yield
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()


def _rec(tmp_path: Path):
    return ASSESSMENT_STORE.create(
        objective="p819",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
    )


def _finding(rec, fid: str, *, pred: str = "POSITIVE") -> AssessmentFinding:
    f = AssessmentFinding(
        finding_id=fid,
        assessment_id=rec.assessment_id,
        title=fid,
        tool_id="echo_probe",
        verification_state=VerificationState.HUMAN_REVIEW_REQUIRED.value,
        observation_ids=[f"obs_{fid}"],
        artifact_sha256s=["a" * 64],
        execution_ids=[f"e_{fid}"],
        is_simulation=True,
        independent_sources=1,
        confirmed=True,  # must be hidden in blind pack
        system_prediction=pred,
    )
    rec.findings.append(f)
    return f


def test_blinded_package_hides_prediction_and_confirmed(tmp_path: Path):
    rec = _rec(tmp_path)
    _finding(rec, "find_1", pred="POSITIVE")
    pkg = build_blinded_independent_package(rec)
    assert pkg["prediction_and_confirmed_hidden"] is True
    assert pkg["leak_scan"]["ok"] is True
    case = pkg["cases"][0]
    assert "system_prediction" not in case or case.get("system_prediction") is None
    assert "confirmed" not in case or case.get("confirmed") is None
    assert case.get("prediction_hidden") is True
    assert case.get("confirmed_hidden") is True
    assert case.get("system_prediction") in (None,)
    assert case.get("confirmed") in (None,)
    # Finding still has prediction in store — blind case must not expose it
    assert rec.findings[0].system_prediction == "POSITIVE"
    assert rec.findings[0].confirmed is True


def test_requires_two_independent_reviewers(tmp_path: Path):
    rec = _rec(tmp_path)
    _finding(rec, "find_1")
    assert MIN_INDEPENDENT_REVIEWERS >= 2
    bad = assign_independent_reviewers(rec, reviewer_ids=["only_one"])
    assert bad["ok"] is False
    good = assign_independent_reviewers(rec, reviewer_ids=["r1", "r2"])
    assert good["ok"] is True
    assert good["n_reviewers"] == 2
    assert good["n_assignments"] == 2  # 1 finding × 2 reviewers


def test_evidence_based_label_and_agreement(tmp_path: Path):
    rec = _rec(tmp_path)
    _finding(rec, "find_a")
    _finding(rec, "find_b")
    pkg = build_blinded_independent_package(rec)
    case_a = pkg["cases"][0]["case_id"]
    case_b = pkg["cases"][1]["case_id"]
    fid_a, fid_b = pkg["cases"][0]["finding_id"], pkg["cases"][1]["finding_id"]

    record_evidence_based_label(
        rec,
        case_id=case_a,
        finding_id=fid_a,
        reviewer_id="r1",
        evidence_sufficiency="SUFFICIENT",
        finding_correctness="CORRECT",
    )
    record_evidence_based_label(
        rec,
        case_id=case_a,
        finding_id=fid_a,
        reviewer_id="r2",
        evidence_sufficiency="SUFFICIENT",
        finding_correctness="CORRECT",
    )
    record_evidence_based_label(
        rec,
        case_id=case_b,
        finding_id=fid_b,
        reviewer_id="r1",
        evidence_sufficiency="SUFFICIENT",
        finding_correctness="CORRECT",
    )
    record_evidence_based_label(
        rec,
        case_id=case_b,
        finding_id=fid_b,
        reviewer_id="r2",
        evidence_sufficiency="INSUFFICIENT",
        finding_correctness="UNDETERMINED",
    )
    agr = analyze_reviewer_agreement(rec)
    assert agr["n_paired"] == 2
    assert agr["n_agree"] == 1
    assert agr["n_disagree"] == 1
    assert agr["independent_expert_gt"] is False
    disagree = [p for p in agr["per_finding"] if p["status"] == "DISAGREE"]
    assert disagree and disagree[0]["needs_adjudication"] is True


def test_gt_separates_agreed_and_adjudicated(tmp_path: Path):
    rec = _rec(tmp_path)
    pack = run_independent_human_review_workflow(
        rec,
        out_dir=tmp_path / "wf",
        reviewer_ids=["r1", "r2"],
        labels=[],
        adjudications=[],
        claim_independent_experts=False,
    )
    # empty findings → empty GT but workflow ok
    assert pack["ok"] is True
    assert pack["claim_independent_experts"] is False

    rec2 = _rec(tmp_path / "b")
    _finding(rec2, "find_x")
    _finding(rec2, "find_y")
    pack2 = run_independent_human_review_workflow(
        rec2,
        out_dir=tmp_path / "wf2",
        reviewer_ids=["alpha", "beta"],
        labels=[
            {
                "finding_id": "find_x",
                "reviewer_id": "alpha",
                "evidence_sufficiency": "SUFFICIENT",
                "finding_correctness": "CORRECT",
            },
            {
                "finding_id": "find_x",
                "reviewer_id": "beta",
                "evidence_sufficiency": "SUFFICIENT",
                "finding_correctness": "CORRECT",
            },
            {
                "finding_id": "find_y",
                "reviewer_id": "alpha",
                "evidence_sufficiency": "SUFFICIENT",
                "finding_correctness": "CORRECT",
            },
            {
                "finding_id": "find_y",
                "reviewer_id": "beta",
                "evidence_sufficiency": "SUFFICIENT",
                "finding_correctness": "INCORRECT",
            },
        ],
        adjudications=[
            {
                "finding_id": "find_y",
                "adjudicator_id": "adj1",
                "primary_label": "NOT_SUPPORTED",
                "rationale": "tie-break",
            }
        ],
        claim_independent_experts=False,
    )
    gt = pack2["ground_truth"]
    assert gt["n_agreed"] == 1
    assert gt["n_adjudicated"] == 1
    assert gt["n_pending_disagreement"] == 0
    assert (tmp_path / "wf2" / "gt" / "GT_AGREED.jsonl").is_file()
    assert (tmp_path / "wf2" / "gt" / "GT_ADJUDICATED.jsonl").is_file()
    assert gt["independent_expert_gt"] is False


def test_duplicate_reviewer_label_rejected(tmp_path: Path):
    rec = _rec(tmp_path)
    _finding(rec, "find_z")
    pkg = build_blinded_independent_package(rec)
    cid = pkg["cases"][0]["case_id"]
    r1 = record_evidence_based_label(
        rec,
        case_id=cid,
        finding_id="find_z",
        reviewer_id="r1",
        evidence_sufficiency="UNCLEAR",
        finding_correctness="UNDETERMINED",
    )
    assert r1["ok"] is True
    r2 = record_evidence_based_label(
        rec,
        case_id=cid,
        finding_id="find_z",
        reviewer_id="r1",
        evidence_sufficiency="SUFFICIENT",
        finding_correctness="CORRECT",
    )
    assert r2["ok"] is False
    assert r2["error"] == "duplicate_reviewer_label"
