"""Typed contracts for the passive cybersecurity Tool Agent."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


ToolName = Literal[
    "rag_retrieve",
    "rag_query",
    "code_detect",
    "platform_status",
    "dataset_summary",
    "passive_job_status",
    "passive_assessment_upload",
    "evaluate_threshold",
    "research_dataset_audit",
]

ToolOutcome = Literal["success", "failure", "unauthorized", "timeout", "refused"]


class ToolCall(BaseModel):
    tool: ToolName
    arguments: dict[str, Any] = Field(default_factory=dict)
    outcome: ToolOutcome = "success"
    execution_verified: bool = True
    simulated_tool_output: bool = False
    request_redacted: dict[str, Any] = Field(default_factory=dict)
    response_redacted: dict[str, Any] = Field(default_factory=dict)
    raw_hash_sha256: str | None = None
    error: str | None = None
    duration_ms: float | None = None


class AssessmentFinding(BaseModel):
    title: str
    detail: str
    severity: Literal["info", "low", "medium", "high", "critical"] = "info"
    evidence_doc_ids: list[str] = Field(default_factory=list)
    tool_names: list[str] = Field(default_factory=list)
    source_references: list[dict[str, Any]] = Field(default_factory=list)


class AssessmentReport(BaseModel):
    schema_version: str = "agent_report_v1.0.0"
    summary: str
    findings: list[AssessmentFinding] = Field(default_factory=list)
    evidence_doc_ids: list[str] = Field(default_factory=list)
    source_references: list[dict[str, Any]] = Field(default_factory=list)
    tool_traces: list[ToolCall] = Field(default_factory=list)
    verification_status: str = "no_claims"
    uncertainty: list[str] = Field(default_factory=list)
    human_review_recommended: bool = False
    safety: dict[str, Any] = Field(default_factory=dict)


class AgentRun(BaseModel):
    schema_version: str = "agent_run_v1.0.0"
    run_id: str
    query: str
    refused: bool = False
    refuse_reason: str | None = None
    steps_planned: list[str] = Field(default_factory=list)
    tool_calls: list[ToolCall] = Field(default_factory=list)
    report: AssessmentReport | None = None
    narrative: str | None = None
    verification_status: str | None = None
    audit_logged: bool = False
    authz_decisions: list[dict[str, Any]] = Field(default_factory=list)
