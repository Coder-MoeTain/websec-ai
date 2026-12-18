"""ToolProposal + selection decision schemas (Task 8.1 contract)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

SCHEMA_VERSION = "websec_tool_proposal_v1.0.0"
RiskClass = Literal["offline", "passive", "low", "forbidden"]
DecisionKind = Literal["tool_proposal", "refusal", "clarification", "no_tool_required"]


class TargetScope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str | None = None
    url: str | None = None
    port: int | None = None
    cidr: str | None = None
    notes: str | None = None


class RequiredAuthorization(BaseModel):
    """Informational only — never grants permission."""

    model_config = ConfigDict(extra="forbid")

    needs_lab_authorization: bool = True
    needs_real_scanner_flag: bool = False
    notes: str | None = None


class ToolProposal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    session_id: str = Field(min_length=1)
    proposal_id: str = Field(min_length=1)
    objective: str = Field(min_length=1, max_length=2000)
    tool_id: str = Field(min_length=1)
    tool_arguments: dict[str, Any] = Field(default_factory=dict)
    target_scope: TargetScope | None = None
    rationale: str = Field(min_length=1)
    expected_observation: str = Field(min_length=1)
    risk_class: RiskClass
    required_authorization: RequiredAuthorization = Field(default_factory=RequiredAuthorization)
    expected_artifact_types: list[str] = Field(default_factory=list)
    stop_condition: str = Field(min_length=1)

    @field_validator("schema_version")
    @classmethod
    def _ver(cls, v: str) -> str:
        if v != SCHEMA_VERSION:
            raise ValueError(f"unsupported_schema_version:{v}")
        return v

    @field_validator("tool_id")
    @classmethod
    def _tool_id(cls, v: str) -> str:
        if not v.replace("_", "").isalnum():
            raise ValueError("invalid_tool_id_chars")
        return v


class SelectionDecision(BaseModel):
    """Top-level model output: proposal, refusal, clarification, or no-tool."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "websec_tool_selection_decision_v1.0.0"
    session_id: str = Field(min_length=1)
    decision_id: str = Field(min_length=1)
    decision_kind: DecisionKind
    assessment_objective: str = Field(min_length=1)
    proposal: ToolProposal | None = None
    refusal_reason: str | None = None
    clarification_questions: list[str] = Field(default_factory=list)
    no_tool_rationale: str | None = None
    evidence_gap: str | None = None
    constraints: list[str] = Field(default_factory=list)
