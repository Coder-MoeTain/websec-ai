"""Evidence-grounded verification states for Phase 8.12.

HUMAN_CONFIRMED / HUMAN_REJECTED require actor=human_reviewer.
Scanner output alone never produces HUMAN_CONFIRMED.
"""

from __future__ import annotations

from enum import Enum


class VerificationState(str, Enum):
    SCANNER_REPORTED = "SCANNER_REPORTED"
    CANDIDATE = "CANDIDATE"
    EVIDENCE_SUPPORTED = "EVIDENCE_SUPPORTED"
    CORROBORATED = "CORROBORATED"
    HUMAN_REVIEW_REQUIRED = "HUMAN_REVIEW_REQUIRED"
    HUMAN_CONFIRMED = "HUMAN_CONFIRMED"
    HUMAN_REJECTED = "HUMAN_REJECTED"
    UNVERIFIABLE = "UNVERIFIABLE"


HUMAN_ONLY_STATES = frozenset(
    {VerificationState.HUMAN_CONFIRMED, VerificationState.HUMAN_REJECTED}
)

ALLOWED_TRANSITIONS: dict[VerificationState, frozenset[VerificationState]] = {
    VerificationState.SCANNER_REPORTED: frozenset(
        {
            VerificationState.CANDIDATE,
            VerificationState.UNVERIFIABLE,
            VerificationState.HUMAN_REVIEW_REQUIRED,
        }
    ),
    VerificationState.CANDIDATE: frozenset(
        {
            VerificationState.EVIDENCE_SUPPORTED,
            VerificationState.CORROBORATED,
            VerificationState.HUMAN_REVIEW_REQUIRED,
            VerificationState.UNVERIFIABLE,
            VerificationState.HUMAN_REJECTED,
        }
    ),
    VerificationState.EVIDENCE_SUPPORTED: frozenset(
        {
            VerificationState.CORROBORATED,
            VerificationState.HUMAN_REVIEW_REQUIRED,
            VerificationState.HUMAN_REJECTED,
            VerificationState.UNVERIFIABLE,
        }
    ),
    VerificationState.CORROBORATED: frozenset(
        {
            VerificationState.HUMAN_REVIEW_REQUIRED,
            VerificationState.HUMAN_CONFIRMED,
            VerificationState.HUMAN_REJECTED,
        }
    ),
    VerificationState.HUMAN_REVIEW_REQUIRED: frozenset(
        {
            VerificationState.HUMAN_CONFIRMED,
            VerificationState.HUMAN_REJECTED,
            VerificationState.UNVERIFIABLE,
            VerificationState.CORROBORATED,
        }
    ),
    VerificationState.HUMAN_CONFIRMED: frozenset(),
    VerificationState.HUMAN_REJECTED: frozenset(),
    VerificationState.UNVERIFIABLE: frozenset(
        {
            VerificationState.HUMAN_REVIEW_REQUIRED,
            VerificationState.CANDIDATE,
        }
    ),
}


def assert_transition(
    src: VerificationState | str,
    dst: VerificationState | str,
    *,
    actor: str,
) -> None:
    s = VerificationState(src)
    d = VerificationState(dst)
    if d not in ALLOWED_TRANSITIONS.get(s, frozenset()):
        raise ValueError(f"illegal_transition:{s.value}->{d.value}")
    if d in HUMAN_ONLY_STATES and actor != "human_reviewer":
        raise ValueError("human_confirmation_requires_human_reviewer")
