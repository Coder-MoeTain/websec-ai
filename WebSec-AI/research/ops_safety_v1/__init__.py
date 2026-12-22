"""Ops safety v1: egress noise governor and mid-run operator Q&A.

Clean-room Python reimplementations of two ARTEX operational-safety concepts
(AGPL-3.0): a per-host egress noise governor (token bucket + concurrency cap +
429/503 backoff) and a "side question" board that suspends work to ask a human.
No ARTEX code is copied; MIT-licensed as part of WebSec-AI.

Both are compatible with the passive, lab-only stance: the governor only
*throttles* traffic the operator already authorized against the designated lab,
and the side-question board is a human-in-the-loop control, not an autonomy
expander. A companion design note, ``research/documentation/RSI_SAFETY_CONTRACT.md``,
records the guardrails any future self-improvement work must meet.
"""

from __future__ import annotations

from research.ops_safety_v1.egress_governor import (
    EgressDecision,
    EgressGovernor,
)
from research.ops_safety_v1.side_question import SideQuestion, SideQuestionBoard

__all__ = [
    "EgressDecision",
    "EgressGovernor",
    "SideQuestion",
    "SideQuestionBoard",
]
