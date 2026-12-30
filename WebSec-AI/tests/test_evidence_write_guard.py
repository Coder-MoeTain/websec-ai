"""Rebuilding a package must never erase human judgments or recorded completions."""

from __future__ import annotations

import json

import pytest

from research.evidence_write_guard import (
    EvidenceOverwriteError,
    assert_completions_not_lost,
    assert_no_human_work,
)
from research.finding_recommendation_live_eval_v1 import evaluate as live
from research.finding_recommendation_review_v1 import package, phase8_9h
from research.finding_recommendation_review_v1.schema import empty_adjudication, empty_reviewer_response


def _write(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")


def _read(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_empty_templates_are_replaceable(tmp_path):
    _write(tmp_path / "reviewer_slots/reviewer_slot_01/responses.jsonl", [empty_reviewer_response("c1", "reviewer_slot_01")])
    _write(tmp_path / "adjudication/adjudication.jsonl", [empty_adjudication("c1")])
    assert_no_human_work(tmp_path)


@pytest.mark.parametrize(
    "change",
    [
        {"judgment": "correct"},
        {"completed": True},
        {"reviewer_rationale": "partial note, not finished"},
        {"evidence_sufficient": False},
        {"assignment_status": "ASSIGNED"},
    ],
)
def test_any_reviewer_input_blocks_rebuild(tmp_path, change):
    row = {**empty_reviewer_response("c1", "reviewer_slot_02"), **change}
    _write(tmp_path / "reviewer_slots/reviewer_slot_02/responses.jsonl", [row])
    with pytest.raises(EvidenceOverwriteError, match="human review work"):
        assert_no_human_work(tmp_path)


def test_adjudication_blocks_rebuild(tmp_path):
    _write(tmp_path / "adjudication/adjudication.jsonl", [{**empty_adjudication("c1"), "final_judgment": "correct"}])
    with pytest.raises(EvidenceOverwriteError):
        assert_no_human_work(tmp_path)


def test_corrupt_response_file_blocks_rebuild(tmp_path):
    path = tmp_path / "reviewer_slots/reviewer_slot_01/responses.jsonl"
    path.parent.mkdir(parents=True)
    path.write_text('{"case_id": "c1", "judg', encoding="utf-8")
    with pytest.raises(EvidenceOverwriteError, match="not readable"):
        assert_no_human_work(tmp_path)


@pytest.mark.parametrize(
    ("module", "build"),
    [(package, package.build_review_package), (phase8_9h, phase8_9h.build_8_9h_package)],
    ids=["8.9D", "8.9H"],
)
def test_real_builders_preserve_reviewer_answers(tmp_path, monkeypatch, module, build):
    monkeypatch.setattr(module, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(module, "REPORT_DIR", tmp_path / "reports")
    build(write=True)
    responses = tmp_path / "data/reviewer_slots/reviewer_slot_01/responses.jsonl"
    rows = _read(responses)
    rows[0].update(judgment="correct", completed=True)
    _write(responses, rows)
    shown = (tmp_path / "data/blinded/cases_blinded.jsonl").read_bytes()

    with pytest.raises(EvidenceOverwriteError):
        build(write=True)

    assert _read(responses)[0]["judgment"] == "correct"
    assert (tmp_path / "data/blinded/cases_blinded.jsonl").read_bytes() == shown


def test_blocked_live_run_cannot_replace_recorded_completions(tmp_path, monkeypatch):
    monkeypatch.setattr(live, "REPORT_DIR", tmp_path)
    monkeypatch.delenv("PHASE89E_FULL_GPU", raising=False)
    monkeypatch.delenv("PHASE89E_USER_APPROVED_CONFIG", raising=False)
    per_case = tmp_path / "PER_CASE_RESULTS.jsonl"
    _write(per_case, [{"case_id": "c1", "raw_model_completion": "real", "raw_model_completion_recorded": True}])
    before = per_case.read_bytes()
    with pytest.raises(EvidenceOverwriteError, match="records 1 model completion"):
        live.run_live_evaluation(write_reports=True)
    assert per_case.read_bytes() == before
    assert not (tmp_path / "PREFLIGHT.json").exists()


def test_equal_or_better_run_may_replace(tmp_path):
    per_case = tmp_path / "PER_CASE_RESULTS.jsonl"
    _write(per_case, [{"raw_model_completion_recorded": True}])
    assert_completions_not_lost(per_case, [{"raw_model_completion_recorded": True}])
    assert_completions_not_lost(tmp_path / "missing.jsonl", [])
