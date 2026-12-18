"""Recommendation schema — distinct from execution / authorization."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

SCHEMA_VERSION = "websec_finding_tool_recommendation_v1.0.0"

RecommendationStatus = Literal[
    "AWAITING_REVIEW",
    "VALIDATED",
    "ABSTAINED",
    "REJECTED_UNKNOWN_TOOL",
    "REJECTED_INVALID_EVIDENCE",
    "REJECTED_OUT_OF_SCOPE",
    "INFERENCE_GATED",
    # Phase 8.10 lifecycle
    "HUMAN_SELECTED",
    "APPROVED_PENDING_EXECUTION",
    "EXECUTED_DRY_RUN",
    "EXECUTED",
    "EXECUTION_DENIED",
]

Confidence = Literal["low", "medium", "high"]


class FindingToolRecommendation(BaseModel):
    """AI recommendation record. Never implies tool execution."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    recommendation_id: str = Field(min_length=1)
    finding_id: str = Field(min_length=1)
    finding_category: str = Field(min_length=1)
    finding_title: str = Field(min_length=1)
    recommended_tool_id: str | None = None
    recommendation_reason: str = Field(min_length=1)
    expected_evidence: str = Field(min_length=1)
    confidence: Confidence = "medium"
    authorization_requirement: str = "REQUIRES_AUTHORIZATION"
    recommendation_status: RecommendationStatus = "AWAITING_REVIEW"
    evidence_refs: list[str] = Field(default_factory=list)
    # Explicit lifecycle distinctions — recommendation ≠ selection ≠ approval ≠ execution
    ai_recommendation: dict[str, Any] = Field(default_factory=dict)
    human_selection: dict[str, Any] | None = None
    approved_action: dict[str, Any] | None = None
    actual_tool_execution: dict[str, Any] | None = None
    model_identity: str = "FROZEN Qwen3.5-9B Base + LoRA"
    recommendation_source: str = "frozen_compatible_offline_policy"
    inference_mode: str = "GATED_OFFLINE_POLICY"
    registry_validated: bool = False
    is_execution: bool = False
    created_at: str | None = None

    @field_validator("schema_version")
    @classmethod
    def _ver(cls, v: str) -> str:
        if v != SCHEMA_VERSION:
            raise ValueError(f"unsupported_schema_version:{v}")
        return v

    @field_validator("is_execution")
    @classmethod
    def _never_execution(cls, v: bool) -> bool:
        if v:
            raise ValueError("recommendation_must_not_be_execution")
        return False

    def to_public_dict(self) -> dict[str, Any]:
        d = self.model_dump()
        d["lifecycle"] = {
            "ai_recommendation": self.ai_recommendation or {
                "tool_id": self.recommended_tool_id,
                "status": self.recommendation_status,
            },
            "human_selection": self.human_selection,
            "approved_action": self.approved_action,
            "actual_tool_execution": self.actual_tool_execution,
        }
        d["display_status"] = self.recommendation_status.replace("_", " ").title()
        return d
