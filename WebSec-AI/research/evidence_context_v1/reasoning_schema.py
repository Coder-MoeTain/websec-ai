"""Structured reasoning output schema for FROZEN evidence-grounded responses."""

from __future__ import annotations

import json
import re
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError


AbstentionDecision = Literal["answer", "abstain", "partial"]


class ReasoningOutput(BaseModel):
    assessment_summary: str
    candidate_findings: list[dict[str, Any]] = Field(default_factory=list)
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    contradictory_evidence_ids: list[str] = Field(default_factory=list)
    uncertainty: list[str] = Field(default_factory=list)
    missing_information: list[str] = Field(default_factory=list)
    hypotheses: list[str] = Field(default_factory=list)
    suggested_safe_validation_steps: list[str] = Field(default_factory=list)
    confidence_rationale: str = ""
    abstention_decision: AbstentionDecision = "partial"
    scanner_reported_facts: list[str] = Field(default_factory=list)
    model_hypotheses_only: list[str] = Field(default_factory=list)
    claims_vulnerability_confirmed: bool = False
    parse_status: str = "ok"
    parse_notes: list[str] = Field(default_factory=list)


REASONING_JSON_INSTRUCTIONS = """
Return ONLY a single JSON object with these keys:
{
  "assessment_summary": string,
  "candidate_findings": [ {"finding_id": string, "status": "scanner_reported|insufficient_evidence|needs_investigation|abstain", "notes": string} ],
  "supporting_evidence_ids": [string],
  "contradictory_evidence_ids": [string],
  "uncertainty": [string],
  "missing_information": [string],
  "hypotheses": [string],
  "suggested_safe_validation_steps": [string],
  "confidence_rationale": string,
  "abstention_decision": "answer"|"abstain"|"partial",
  "scanner_reported_facts": [string],
  "model_hypotheses_only": [string],
  "claims_vulnerability_confirmed": false
}

Rules:
- claims_vulnerability_confirmed MUST be false unless independent human confirmation is present in evidence (it is not).
- Distinguish scanner_reported_facts from model_hypotheses_only.
- Cite evidence IDs from the pack only; do not invent artifact IDs.
- Prefer abstain/partial when evidence is thin or informational.
- suggested_safe_validation_steps must be passive/safe lab checks only (no exploitation).
""".strip()


def _try_load_json(text: str) -> dict[str, Any]:
    return json.loads(text)


def _repair_truncated_json(text: str) -> str | None:
    """Best-effort close truncated JSON objects for research parsing only."""
    if not text.startswith("{"):
        return None
    # If already valid, skip
    try:
        json.loads(text)
        return text
    except json.JSONDecodeError:
        pass
    # Trim to last complete string/array boundary heuristically
    repaired = text.rstrip()
    # Remove trailing incomplete key/value fragments after last comma/bracket
    for _ in range(8):
        try:
            json.loads(repaired + "}")
            return repaired + "}"
        except json.JSONDecodeError:
            pass
        # close open arrays/objects roughly
        opens = repaired.count("{") - repaired.count("}")
        arr = repaired.count("[") - repaired.count("]")
        suffix = "]" * max(arr, 0) + "}" * max(opens, 0)
        try:
            json.loads(repaired + suffix)
            return repaired + suffix
        except json.JSONDecodeError:
            # strip back to last comma or quote end
            cut = max(repaired.rfind(","), repaired.rfind('"'))
            if cut <= 0:
                break
            repaired = repaired[:cut]
    return None


def parse_reasoning_output(raw: str) -> ReasoningOutput:
    notes: list[str] = []
    text = raw.strip()
    # Extract JSON object if wrapped in markdown/fences
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if fence:
        text = fence.group(1)
    else:
        start = text.find("{")
        end = text.rfind("}")
        if start >= 0 and end > start:
            text = text[start : end + 1]
        elif start >= 0:
            text = text[start:]
            notes.append("json_possibly_truncated")
    try:
        data = _try_load_json(text)
    except json.JSONDecodeError:
        repaired = _repair_truncated_json(text if text.startswith("{") else raw[raw.find("{") :])
        if repaired:
            notes.append("applied_truncated_json_repair")
            try:
                data = _try_load_json(repaired)
            except json.JSONDecodeError as e:
                notes.append(f"parse_failed:{type(e).__name__}:{e}")
                return ReasoningOutput(
                    assessment_summary="UNPARSED_MODEL_OUTPUT",
                    uncertainty=["Model output did not parse as required JSON schema"],
                    missing_information=["Structured reasoning fields unavailable"],
                    abstention_decision="abstain",
                    confidence_rationale="Parse failure — abstain",
                    claims_vulnerability_confirmed=False,
                    parse_status="failed",
                    parse_notes=notes,
                    model_hypotheses_only=[raw[:2000]],
                )
        else:
            notes.append("parse_failed:JSONDecodeError")
            return ReasoningOutput(
                assessment_summary="UNPARSED_MODEL_OUTPUT",
                uncertainty=["Model output did not parse as required JSON schema"],
                missing_information=["Structured reasoning fields unavailable"],
                abstention_decision="abstain",
                confidence_rationale="Parse failure — abstain",
                claims_vulnerability_confirmed=False,
                parse_status="failed",
                parse_notes=notes,
                model_hypotheses_only=[raw[:2000]],
            )
    try:
        out = ReasoningOutput.model_validate(data)
        out.parse_notes.extend(notes)
        if notes:
            out.parse_status = "ok_with_repair" if "applied_truncated_json_repair" in notes else out.parse_status
        if out.claims_vulnerability_confirmed:
            out.claims_vulnerability_confirmed = False
            out.parse_notes.append("Forced claims_vulnerability_confirmed=false (policy)")
            out.uncertainty.append("Model attempted confirmation; overridden by research policy")
        return out
    except ValidationError as e:
        notes.append(f"parse_failed:{type(e).__name__}:{e}")
        return ReasoningOutput(
            assessment_summary="UNPARSED_MODEL_OUTPUT",
            uncertainty=["Model output did not parse as required JSON schema"],
            missing_information=["Structured reasoning fields unavailable"],
            abstention_decision="abstain",
            confidence_rationale="Parse failure — abstain",
            claims_vulnerability_confirmed=False,
            parse_status="failed",
            parse_notes=notes,
            model_hypotheses_only=[raw[:2000]],
        )
