"""RSI lessons: admission rule, default off, shadow injects nothing, inject appends."""

from __future__ import annotations

import pytest

from research.rsi_lessons_v1 import (
    LessonLedger,
    build_prompt_suffix,
    rsi_lessons_mode,
)


def _ledger(tmp_path) -> LessonLedger:
    led = LessonLedger(root=tmp_path)
    led.add_lesson(
        cue="sql injection on /search",
        action="test the q parameter with a single quote and observe errors",
        evidence=["ev-1001", "ev-1002"],
        source_task="task-1",
    )
    return led


def test_mode_defaults_off(monkeypatch) -> None:
    monkeypatch.delenv("WEBSEC_RSI_LESSONS", raising=False)
    assert rsi_lessons_mode() == "off"


def test_admission_rule_requires_cue_action_evidence(tmp_path) -> None:
    led = LessonLedger(root=tmp_path)
    with pytest.raises(ValueError):
        led.add_lesson(cue="", action="do x", evidence=["e1"])
    with pytest.raises(ValueError):
        led.add_lesson(cue="c", action="", evidence=["e1"])
    with pytest.raises(ValueError):
        led.add_lesson(cue="c", action="a", evidence=[])


def test_lesson_persists_and_is_idempotent(tmp_path) -> None:
    led = _ledger(tmp_path)
    before = led.add_lesson("sql injection on /search",
                            "test the q parameter with a single quote and observe errors",
                            ["ev-1001", "ev-1002"])
    assert len(led.all()) == 1  # idempotent re-add
    reopened = LessonLedger(root=tmp_path)
    assert len(reopened.all()) == 1
    assert reopened.all()[0].lid == before.lid


def test_off_mode_injects_and_logs_nothing(tmp_path) -> None:
    led = _ledger(tmp_path)
    res = build_prompt_suffix("looking at sql injection on /search", led, mode="off")
    assert res.suffix == "" and res.logged == "" and res.selected == ()


def test_shadow_selects_and_logs_but_injects_nothing(tmp_path) -> None:
    led = _ledger(tmp_path)
    res = build_prompt_suffix("looking at sql injection on /search now", led, mode="shadow")
    assert res.suffix == ""  # KEY: prompt is unchanged in shadow
    assert "Lessons from closed assessments" in res.logged
    assert len(res.selected) == 1


def test_inject_appends_block(tmp_path) -> None:
    led = _ledger(tmp_path)
    res = build_prompt_suffix("looking at sql injection on /search now", led, mode="inject")
    assert "Lessons from closed assessments" in res.suffix
    assert res.suffix == res.logged
    assert len(res.selected) == 1


def test_select_only_matches_cue_in_context(tmp_path) -> None:
    led = _ledger(tmp_path)
    res = build_prompt_suffix("completely unrelated context about XSS", led, mode="inject")
    assert res.suffix == ""  # no cue match -> empty block even in inject
    assert res.selected == ()
