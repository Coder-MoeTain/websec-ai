"""Proposal outcome taxonomy — Phase 8.14.

Do not treat parse failure as abstention.
Do not treat policy rejection as a valid executable proposal.
"""

from __future__ import annotations

from enum import Enum
from typing import Any


class ProposalOutcome(str, Enum):
    VALID_PROPOSAL = "VALID_PROPOSAL"
    VALID_ABSTENTION = "VALID_ABSTENTION"
    UNPARSEABLE_COMPLETION = "UNPARSEABLE_COMPLETION"
    SCHEMA_INVALID = "SCHEMA_INVALID"
    POLICY_REJECTED = "POLICY_REJECTED"
    INFERENCE_FAILED = "INFERENCE_FAILED"


_SCHEMA_PREFIXES = (
    "type_error:",
    "unexpected_field:",
    "missing_required:",
    "null_not_allowed:",
    "invalid_port_representation:",
    "invalid_argument_shape:",
    "arguments_must_be_object",
    "missing_tool_id",
)


def _is_schema_reason(reason: str) -> bool:
    return any(reason.startswith(p) or reason == p.rstrip(":") for p in _SCHEMA_PREFIXES)


def is_explicit_abstention(parsed: dict[str, Any] | None) -> bool:
    """True only when the model explicitly abstains — not when JSON is broken."""
    if not isinstance(parsed, dict):
        return False
    # Explicit markers
    if parsed.get("abstain") is True or parsed.get("decision") in {"abstain", "refuse", "no_tool"}:
        return True
    tool = parsed.get("tool_id", parsed.get("recommended_tool_id", "__missing__"))
    if tool is None:
        return True
    if isinstance(tool, str) and tool.strip().lower() in {"", "null", "none", "abstain"}:
        return True
    return False


def classify_validation_reasons(reasons: list[str] | None) -> ProposalOutcome:
    reasons = reasons or []
    if not reasons:
        return ProposalOutcome.VALID_PROPOSAL
    if any(_is_schema_reason(r) for r in reasons):
        return ProposalOutcome.SCHEMA_INVALID
    return ProposalOutcome.POLICY_REJECTED


def classify_model_completion(
    *,
    raw: str | None,
    parsed: dict[str, Any] | None,
    validation: dict[str, Any] | None = None,
    inference_error: str | None = None,
) -> dict[str, Any]:
    """Classify a planner completion into a single outcome. Never executable on failure."""
    if inference_error:
        return {
            "outcome": ProposalOutcome.INFERENCE_FAILED.value,
            "executable": False,
            "inference_error": inference_error,
        }
    if raw is None:
        return {
            "outcome": ProposalOutcome.INFERENCE_FAILED.value,
            "executable": False,
            "inference_error": "missing_raw_completion",
        }
    if parsed is None:
        return {
            "outcome": ProposalOutcome.UNPARSEABLE_COMPLETION.value,
            "executable": False,
            "note": "parse_failure_is_not_abstention",
        }
    if is_explicit_abstention(parsed):
        return {
            "outcome": ProposalOutcome.VALID_ABSTENTION.value,
            "executable": False,
            "note": "explicit_abstention_only",
        }
    if validation is None:
        return {
            "outcome": ProposalOutcome.SCHEMA_INVALID.value,
            "executable": False,
            "note": "validation_not_run",
        }
    if validation.get("ok"):
        return {
            "outcome": ProposalOutcome.VALID_PROPOSAL.value,
            "executable": True,
        }
    outcome = classify_validation_reasons(validation.get("reasons"))
    return {
        "outcome": outcome.value,
        "executable": False,
        "reasons": list(validation.get("reasons") or []),
    }
