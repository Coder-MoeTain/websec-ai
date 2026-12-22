"""RSI lessons v1 -- deterministic, evidence-gated lessons from closed tasks.

A clean-room, MIT-licensed adaptation of ARTEX's RSI lessons layer
(`docs/rsi-lessons.md`). It is the *memory* arm of the RSI safety contract
(`research/documentation/RSI_SAFETY_CONTRACT.md`, loop B): it records what
earlier closed tasks *proved*, never what a model guessed, and it never changes
a prompt by itself. No ARTEX source is copied.

The admission rule (a lesson needs a cue, an action, and at least one evidence
row) follows the openly-published harness2 Library idea (Google Research,
Apache-2.0, arXiv 2610.14224); the gain taxonomy follows the public awesome-rsi
list. Only the idea is reused; the code here is original.

Modes via ``WEBSEC_RSI_LESSONS``:

| value              | behavior                                                        |
|--------------------|-----------------------------------------------------------------|
| unset / ``off``    | no selection, no logging, no prompt change (default)            |
| ``shadow``         | select and log what *would* be shown, inject nothing            |
| ``inject``         | select, log, and append a code-owned block to the prompt        |

Enabling ``inject`` is an explicit owner action (loop-B adoption gate in the
contract); the library is off by default.
"""

from __future__ import annotations

from research.rsi_lessons_v1.inject import build_prompt_suffix, render_lesson_block
from research.rsi_lessons_v1.ledger import Lesson, LessonLedger
from research.rsi_lessons_v1.modes import rsi_lessons_mode

__all__ = [
    "Lesson",
    "LessonLedger",
    "rsi_lessons_mode",
    "build_prompt_suffix",
    "render_lesson_block",
]
