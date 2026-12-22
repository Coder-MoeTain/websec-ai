"""Code-owned prompt block. Shadow injects NOTHING; inject appends only.

``build_prompt_suffix`` is the single choke point. In ``off`` it returns an
empty suffix and logs nothing. In ``shadow`` it selects lessons and returns the
block that *would* have been shown as ``logged`` -- but the ``suffix`` is still
empty, so the prompt is unchanged. Only ``inject`` returns a non-empty suffix,
and the block is appended after the rendered prompt (never edited into it).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from research.rsi_lessons_v1.ledger import Lesson, LessonLedger
from research.rsi_lessons_v1.modes import (
    MODE_INJECT,
    MODE_OFF,
    MODE_SHADOW,
    rsi_lessons_mode,
)

_HEADER = "## Lessons from closed assessments (evidence-gated, advisory)"


def render_lesson_block(lessons: list[Lesson]) -> str:
    if not lessons:
        return ""
    lines = [_HEADER]
    for les in lessons:
        lines.append(f"- When {les.cue}: {les.action} (evidence: {len(les.evidence)} row(s))")
    return "\n".join(lines)


@dataclass(frozen=True)
class SuffixResult:
    mode: str
    suffix: str          # what is actually appended to the prompt (empty unless inject)
    logged: str          # what would be / was shown (for shadow logging + audit)
    selected: tuple[str, ...]  # lesson ids selected

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "suffix": self.suffix,
            "logged": self.logged,
            "selected": list(self.selected),
        }


def build_prompt_suffix(
    context: str,
    ledger: LessonLedger,
    *,
    mode: str | None = None,
    limit: int = 5,
) -> SuffixResult:
    mode = (mode or rsi_lessons_mode()).strip().lower()
    if mode == MODE_OFF:
        return SuffixResult(mode=MODE_OFF, suffix="", logged="", selected=())
    lessons = ledger.select(context, limit=limit)
    block = render_lesson_block(lessons)
    ids = tuple(les.lid for les in lessons)
    if mode == MODE_SHADOW:
        # Select and log, but inject nothing into the prompt.
        return SuffixResult(mode=MODE_SHADOW, suffix="", logged=block, selected=ids)
    if mode == MODE_INJECT:
        return SuffixResult(mode=MODE_INJECT, suffix=block, logged=block, selected=ids)
    return SuffixResult(mode=MODE_OFF, suffix="", logged="", selected=())
