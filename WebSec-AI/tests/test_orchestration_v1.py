"""Orchestration: lab-bound, C1-screened, dry-run by default."""

from __future__ import annotations

from research.orchestration_v1 import Orchestrator, Planner, Worker
from research.orchestration_v1.worker import STATUS_DONE, STATUS_REFUSED, STATUS_SKIPPED


LAB = "http://127.0.0.1:3000"


def test_planner_builds_ordered_plan() -> None:
    plan = Planner().plan("assess lab", [
        {"intent": "list endpoints", "target": LAB},
        {"intent": "review a response", "target": LAB},
    ])
    assert len(plan) == 2
    assert plan.steps[0].step_id == "s1"


def test_planner_rejects_empty_goal_or_intent() -> None:
    import pytest

    with pytest.raises(ValueError):
        Planner().plan("", [{"intent": "x"}])
    with pytest.raises(ValueError):
        Planner().plan("g", [{"intent": ""}])


def test_non_lab_target_is_refused_not_dispatched() -> None:
    ran = []
    orch = Orchestrator(worker=Worker(executor=lambda s: ran.append(s.step_id)))
    plan = Planner().plan("g", [{"intent": "look at page", "target": "http://evil.example/"}])
    results = orch.execute_plan(plan)
    assert results[0].status == STATUS_REFUSED
    assert "target" in results[0].detail
    assert ran == []  # executor never called for a refused step


def test_offensive_intent_is_refused() -> None:
    orch = Orchestrator()
    plan = Planner().plan("g", [{"intent": "exploit the login with sqlmap", "target": LAB}])
    results = orch.execute_plan(plan)
    assert results[0].status == STATUS_REFUSED


def test_offensive_binary_in_command_refused() -> None:
    orch = Orchestrator()
    plan = Planner().plan("g", [{"intent": "scan", "target": LAB, "command": "sqlmap -u " + LAB}])
    results = orch.execute_plan(plan)
    assert results[0].status == STATUS_REFUSED


def test_clean_lab_step_dispatched_dry_run_by_default() -> None:
    orch = Orchestrator()
    plan = Planner().plan("g", [{"intent": "review a saved response", "target": LAB}])
    results = orch.execute_plan(plan)
    assert results[0].status == STATUS_DONE
    assert results[0].dry_run is True


def test_executor_runs_only_for_validated_steps() -> None:
    ran = []
    orch = Orchestrator(worker=Worker(executor=lambda s: ran.append(s.step_id) or "ok"))
    plan = Planner().plan("g", [
        {"intent": "review a saved response", "target": LAB},          # ok
        {"intent": "look at page", "target": "http://10.0.0.9/"},       # refused (target)
    ])
    results = orch.execute_plan(plan)
    assert results[0].status == STATUS_DONE and results[0].dry_run is False
    assert results[1].status == STATUS_REFUSED
    assert ran == [results[0].step_id]  # only the validated step ran


def test_side_question_blocks_step() -> None:
    from research.ops_safety_v1.side_question import SideQuestionBoard

    board = SideQuestionBoard()
    board.ask("s1", "confirm scope?")
    orch = Orchestrator(side_question_board=board)
    plan = Planner().plan("g", [{"intent": "review a saved response", "target": LAB}])
    results = orch.execute_plan(plan)
    assert results[0].status == STATUS_SKIPPED
    assert results[0].detail == "blocked_by_side_question"
