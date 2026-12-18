"""Finding state model for Task 8.6. CONFIRMED is human-only."""

from __future__ import annotations

from enum import Enum


class FindingState(str, Enum):
    OBSERVED = "OBSERVED"
    CANDIDATE = "CANDIDATE"
    CORROBORATED = "CORROBORATED"
    HUMAN_REVIEW_REQUIRED = "HUMAN_REVIEW_REQUIRED"
    CONFIRMED = "CONFIRMED"
    REJECTED = "REJECTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    EVIDENCE_UNAVAILABLE = "EVIDENCE_UNAVAILABLE"


# Actor required for each destination when restricted.
HUMAN_ONLY_STATES = frozenset({FindingState.CONFIRMED})

ALLOWED_TRANSITIONS: dict[FindingState, frozenset[FindingState]] = {
    FindingState.OBSERVED: frozenset(
        {
            FindingState.CANDIDATE,
            FindingState.EVIDENCE_UNAVAILABLE,
            FindingState.INCONCLUSIVE,
            FindingState.HUMAN_REVIEW_REQUIRED,
            FindingState.REJECTED,
        }
    ),
    FindingState.CANDIDATE: frozenset(
        {
            FindingState.CORROBORATED,
            FindingState.HUMAN_REVIEW_REQUIRED,
            FindingState.INCONCLUSIVE,
            FindingState.EVIDENCE_UNAVAILABLE,
            FindingState.REJECTED,
            FindingState.CONFIRMED,  # human-only gated separately
        }
    ),
    FindingState.CORROBORATED: frozenset(
        {
            FindingState.HUMAN_REVIEW_REQUIRED,
            FindingState.CONFIRMED,  # human-only
            FindingState.REJECTED,
            FindingState.INCONCLUSIVE,
        }
    ),
    FindingState.HUMAN_REVIEW_REQUIRED: frozenset(
        {
            FindingState.CONFIRMED,  # human-only
            FindingState.REJECTED,
            FindingState.INCONCLUSIVE,
            FindingState.CORROBORATED,
        }
    ),
    FindingState.CONFIRMED: frozenset(),
    FindingState.REJECTED: frozenset(),
    FindingState.INCONCLUSIVE: frozenset(
        {
            FindingState.HUMAN_REVIEW_REQUIRED,
            FindingState.REJECTED,
            FindingState.CANDIDATE,
        }
    ),
    FindingState.EVIDENCE_UNAVAILABLE: frozenset(
        {
            FindingState.HUMAN_REVIEW_REQUIRED,
            FindingState.INCONCLUSIVE,
        }
    ),
}


def assert_transition(
    src: FindingState | str,
    dst: FindingState | str,
    *,
    actor: str,
) -> None:
    """Raise ValueError if transition is illegal or CONFIRMED without human actor."""
    s = FindingState(src)
    d = FindingState(dst)
    if d not in ALLOWED_TRANSITIONS.get(s, frozenset()):
        raise ValueError(f"illegal_transition:{s.value}->{d.value}")
    if d in HUMAN_ONLY_STATES and actor != "human_reviewer":
        raise ValueError("confirmed_requires_human_reviewer")
