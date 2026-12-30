"""Orchestrator: screen each step through the C1 gates, then dispatch. Lab-bound.

For every step, in order:
  1. intent screen (hardening_v1.intent_gate.screen_query) over intent+command+target
  2. if a target is present, pin it to the designated lab (target_gate.pin_and_check)
  3. optional side-question block (ops_safety_v1) -- a pending blocking question skips
  4. dispatch to the worker (dry-run by default)

A refused or non-lab step is never dispatched. Results are collected per step.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from research.hardening_v1.intent_gate import screen_query
from research.hardening_v1.target_gate import pin_and_check
from research.orchestration_v1.planner import Plan, Step
from research.orchestration_v1.worker import STATUS_REFUSED, STATUS_SKIPPED, Worker, WorkerResult


@dataclass
class Orchestrator:
    worker: Worker = field(default_factory=Worker)
    side_question_board: Any = None  # optional ops_safety_v1.SideQuestionBoard

    def _screen(self, step: Step) -> WorkerResult | None:
        screen = screen_query(step.intent, command=step.command, target=step.target)
        if screen.refuse:
            return WorkerResult(step.step_id, STATUS_REFUSED, detail=f"{screen.layer}:{screen.reason}", dry_run=True)
        if step.target:
            pin = pin_and_check(step.target)
            if not pin.ok:
                return WorkerResult(step.step_id, STATUS_REFUSED, detail=f"target:{pin.reason}", dry_run=True)
        if self.side_question_board is not None:
            try:
                blocking = self.side_question_board.is_blocking(step.step_id)
            except Exception:  # noqa: BLE001
                blocking = False
            if blocking:
                return WorkerResult(step.step_id, STATUS_SKIPPED, detail="blocked_by_side_question", dry_run=True)
        return None

    def execute_step(self, step: Step) -> WorkerResult:
        refusal = self._screen(step)
        if refusal is not None:
            return refusal
        return self.worker.run(step)

    def execute_plan(self, plan: Plan) -> list[WorkerResult]:
        return [self.execute_step(step) for step in plan.steps]
