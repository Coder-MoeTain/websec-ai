"""Phase 8.17 — Human GT evaluation integrity (offline)."""

from __future__ import annotations

from pathlib import Path

import pytest

from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE, AssessmentFinding
from research.autonomous_assessment_v1.eval_harness import (
    MIN_HUMAN_LABELS_FOR_METRICS,
    score_lab_ground_truth,
    stable_finding_key,
)
from research.autonomous_assessment_v1.human_gt_metrics import build_human_gt_metrics_pack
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
        objective="p817",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
    )


def _finding(
    rec,
    *,
    finding_id: str,
    tool_id: str,
    state: str,
    review_id: str | None,
    prediction: str = "POSITIVE",
    confirmed: bool = False,
) -> AssessmentFinding:
    f = AssessmentFinding(
        finding_id=finding_id,
        assessment_id=rec.assessment_id,
        title=f"t-{finding_id}",
        tool_id=tool_id,
        verification_state=state,
        observation_ids=[f"obs_{finding_id}"],
        artifact_sha256s=["a" * 64],
        execution_ids=[f"aex_{finding_id}"],
        is_simulation=True,
        independent_sources=1,
        confirmed=confirmed,
        human_review_id=review_id,
        system_prediction=prediction,
    )
    rec.findings.append(f)
    return f


def test_stable_key_is_finding_id_not_tool_id(tmp_path: Path):
    rec = _rec(tmp_path)
    a = _finding(
        rec,
        finding_id="find_a",
        tool_id="nmap_scan",
        state=VerificationState.HUMAN_CONFIRMED.value,
        review_id="hr1",
        confirmed=True,
    )
    b = _finding(
        rec,
        finding_id="find_b",
        tool_id="nmap_scan",
        state=VerificationState.HUMAN_REJECTED.value,
        review_id="hr2",
    )
    assert stable_finding_key(a) == "find_a"
    assert stable_finding_key(b) == "find_b"
    assert stable_finding_key(a) != a.tool_id


def test_same_tool_multiple_findings_not_collapsed(tmp_path: Path):
    rec = _rec(tmp_path)
    _finding(
        rec,
        finding_id="find_1",
        tool_id="echo_probe",
        state=VerificationState.HUMAN_CONFIRMED.value,
        review_id="hr1",
        confirmed=True,
    )
    _finding(
        rec,
        finding_id="find_2",
        tool_id="echo_probe",
        state=VerificationState.HUMAN_REJECTED.value,
        review_id="hr2",
    )
    pack = build_human_gt_metrics_pack(rec, out_dir=tmp_path / "gt")
    assert pack["n_human_gt_rows"] == 2
    assert pack["keying"] == "finding_id"
    keys = {r["finding_key"] for r in [
        __import__("json").loads(line)
        for line in (tmp_path / "gt" / "HUMAN_LABELS.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]}
    assert keys == {"find_1", "find_2"}
    metrics = pack["metrics"]
    assert metrics["withheld"] is False
    assert metrics["tp"] == 1
    assert metrics["fp"] == 1
    assert metrics["precision"] == 0.5


def test_rejected_only_withholds_when_single_label(tmp_path: Path):
    rec = _rec(tmp_path)
    _finding(
        rec,
        finding_id="find_r",
        tool_id="echo_probe",
        state=VerificationState.HUMAN_REJECTED.value,
        review_id="hr1",
    )
    pack = build_human_gt_metrics_pack(rec, out_dir=tmp_path / "gt_rej")
    assert pack["n_human_gt_rows"] == 1
    assert pack["metrics"]["withheld"] is True
    assert pack["metrics"]["withhold_reason"] == "insufficient_human_labels"
    assert pack["precision_meaningful"] is False
    assert pack["wilson_precision_95"] is None


def test_confirmed_only_withholds_when_below_min(tmp_path: Path):
    assert MIN_HUMAN_LABELS_FOR_METRICS >= 2
    rec = _rec(tmp_path)
    _finding(
        rec,
        finding_id="find_c",
        tool_id="nmap_scan",
        state=VerificationState.HUMAN_CONFIRMED.value,
        review_id="hr1",
        confirmed=True,
    )
    scored = score_lab_ground_truth(
        rec,
        [{"finding_id": "find_c", "label": VerificationState.HUMAN_CONFIRMED.value}],
        predictions=[{"finding_id": "find_c", "prediction": "POSITIVE"}],
    )
    assert scored["withheld"] is True
    assert scored["withhold_reason"] == "insufficient_human_labels"


def test_mixed_labels_scores_and_wilson(tmp_path: Path):
    rec = _rec(tmp_path)
    _finding(
        rec,
        finding_id="find_tp",
        tool_id="zap_passive_or_active",
        state=VerificationState.HUMAN_CONFIRMED.value,
        review_id="hr1",
        confirmed=True,
    )
    _finding(
        rec,
        finding_id="find_fp",
        tool_id="zap_passive_or_active",
        state=VerificationState.HUMAN_REJECTED.value,
        review_id="hr2",
    )
    _finding(
        rec,
        finding_id="find_fn",
        tool_id="nuclei_scan",
        state=VerificationState.HUMAN_CONFIRMED.value,
        review_id="hr3",
        confirmed=True,
        prediction="NEGATIVE",
    )
    pack = build_human_gt_metrics_pack(rec, out_dir=tmp_path / "gt_mix")
    m = pack["metrics"]
    assert m["withheld"] is False
    assert m["tp"] == 1
    assert m["fp"] == 1
    assert m["fn"] == 1
    assert m["precision"] == 0.5
    assert m["recall"] == 0.5
    assert pack["precision_meaningful"] is True
    assert pack["wilson_precision_95"] is not None
    assert pack["wilson_precision_95"]["n"] == 2  # tp+fp, not inflated
    # Separate files exist
    assert (tmp_path / "gt_mix" / "PRE_REVIEW_PREDICTIONS.jsonl").is_file()
    assert (tmp_path / "gt_mix" / "HUMAN_LABELS.jsonl").is_file()


def test_predictions_separated_from_human_labels(tmp_path: Path):
    rec = _rec(tmp_path)
    _finding(
        rec,
        finding_id="find_x",
        tool_id="echo_probe",
        state=VerificationState.HUMAN_REVIEW_REQUIRED.value,
        review_id=None,
        prediction="POSITIVE",
    )
    _finding(
        rec,
        finding_id="find_y",
        tool_id="echo_probe",
        state=VerificationState.HUMAN_REJECTED.value,
        review_id="hr1",
        prediction="POSITIVE",
    )
    _finding(
        rec,
        finding_id="find_z",
        tool_id="nmap_scan",
        state=VerificationState.HUMAN_CONFIRMED.value,
        review_id="hr2",
        confirmed=True,
        prediction="POSITIVE",
    )
    pack = build_human_gt_metrics_pack(rec, out_dir=tmp_path / "gt_sep")
    assert pack["n_prediction_rows"] == 3
    assert pack["n_human_gt_rows"] == 2
    preds = (tmp_path / "gt_sep" / "PRE_REVIEW_PREDICTIONS.jsonl").read_text(encoding="utf-8")
    labels = (tmp_path / "gt_sep" / "HUMAN_LABELS.jsonl").read_text(encoding="utf-8")
    assert "system_prediction_pre_review" in preds
    assert "human_review_only" in labels
    assert "HUMAN_REVIEW_REQUIRED" not in labels
