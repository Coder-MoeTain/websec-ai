"""Worker: dispatch a single validated step. Dry-run unless an executor is given."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from research.orchestration_v1.planner import Step

STATUS_DONE = "done"
STATUS_REFUSED = "refused"
STATUS_SKIPPED = "skipped"
STATUS_ERROR = "error"


@dataclass(frozen=True)
class WorkerResult:
    step_id: str
    status: str
    detail: str = ""
    output: Any = None
    dry_run: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "status": self.status,
            "detail": self.detail,
            "output": self.output,
            "dry_run": self.dry_run,
        }


class Worker:
    """Executes a step that the orchestrator has already validated.

    ``executor`` is a callable ``(Step) -> Any``. When omitted the worker is
    dry-run: it returns success without doing anything.
    """

    def __init__(self, executor: Callable[[Step], Any] | None = None) -> None:
        self._executor = executor

    def run(self, step: Step) -> WorkerResult:
        if self._executor is None:
            return WorkerResult(step.step_id, STATUS_DONE, detail="dry_run", output=None, dry_run=True)
        try:
            output = self._executor(step)
        except Exception as exc:  # noqa: BLE001
            return WorkerResult(step.step_id, STATUS_ERROR, detail=f"{type(exc).__name__}: {exc}", dry_run=False)
        return WorkerResult(step.step_id, STATUS_DONE, detail="executed", output=output, dry_run=False)
