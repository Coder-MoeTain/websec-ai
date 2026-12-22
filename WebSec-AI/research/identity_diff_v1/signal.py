"""Turn an identity-diff into an advisory authorization signal. Never confirmed."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from research.identity_diff_v1.diff import CRED_DIFFERENT, IdentityDiffResult

SIGNAL_NONE = "no_signal"
SIGNAL_POSSIBLE_AUTHZ = "possible_object_or_function_level_authz"


@dataclass(frozen=True)
class AuthzSignal:
    signal: str
    rationale: str
    # Findings are confirmed by a human, never by this tool.
    human_confirmed: bool = False
    status: str = "needs_human_confirmation"

    def to_dict(self) -> dict[str, Any]:
        return {
            "signal": self.signal,
            "rationale": self.rationale,
            "human_confirmed": self.human_confirmed,
            "status": self.status,
        }


def _is_success(status: int) -> bool:
    return 200 <= int(status) < 300


def classify(result: IdentityDiffResult) -> AuthzSignal:
    """Flag a *possible* authz issue when two different identities make the same
    request and both receive the same successful response. Advisory only."""
    if (
        result.request_matches
        and result.credentials == CRED_DIFFERENT
        and result.body_equal
        and _is_success(result.baseline_status)
        and _is_success(result.comparison_status)
    ):
        return AuthzSignal(
            signal=SIGNAL_POSSIBLE_AUTHZ,
            rationale=(
                "Two different credentials produced identical successful responses "
                "to the same request; a human must confirm whether this is a "
                "broken object/function-level authorization control."
            ),
        )
    return AuthzSignal(
        signal=SIGNAL_NONE,
        rationale="No authorization signal from this pair.",
        status="no_action",
    )
