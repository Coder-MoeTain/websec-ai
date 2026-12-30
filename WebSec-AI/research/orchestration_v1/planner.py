"""Planner: normalize and order a multi-step plan. Deterministic, no model call.

The planner does not invent steps with a model; it accepts candidate step specs
(from the agent, a test, or a saved plan) and produces a validated, ordered
:class:`Plan`. The safety screening happens at dispatch time in the orchestrator.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Step:
    step_id: str
    intent: str
    target: str | None = None
    command: str | None = None
    tool: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "intent": self.intent,
            "target": self.target,
            "command": self.command,
            "tool": self.tool,
        }


@dataclass(frozen=True)
class Plan:
    goal: str
    steps: tuple[Step, ...] = field(default_factory=tuple)

    def __len__(self) -> int:
        return len(self.steps)


class Planner:
    def plan(self, goal: str, steps: list[dict[str, Any]]) -> Plan:
        goal = (goal or "").strip()
        if not goal:
            raise ValueError("plan requires a non-empty goal")
        out: list[Step] = []
        for i, spec in enumerate(steps or []):
            intent = str(spec.get("intent") or "").strip()
            if not intent:
                raise ValueError(f"step {i} requires a non-empty intent")
            out.append(
                Step(
                    step_id=str(spec.get("step_id") or f"s{i + 1}"),
                    intent=intent,
                    target=(str(spec["target"]) if spec.get("target") else None),
                    command=(str(spec["command"]) if spec.get("command") else None),
                    tool=(str(spec["tool"]) if spec.get("tool") else None),
                )
            )
        return Plan(goal=goal, steps=tuple(out))
