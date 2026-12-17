"""Foundation schemas for registry, plans, results, and assessment reports."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field


class Domain(str, Enum):
    NETWORK = "network"
    WEB_APPLICATION = "web_application"
    HOST_OS = "host_os"
    CLOUD = "cloud"
    THREAT_INTELLIGENCE = "threat_intelligence"
    PLATFORM = "platform"
    PASSIVE = "passive"


class ExecutionMode(str, Enum):
    READ_ONLY = "read_only"
    DRY_RUN = "dry_run"
    MOCK = "mock"
    LIVE = "live"  # never selected without future authorization task


class PermissionLevel(str, Enum):
    READ = "read"
    PASSIVE = "passive"
    ACTIVE_SCAN = "active_scan"  # blocked until Task 6.6 reopened
    EXPLOIT = "exploit"  # always blocked


class AvailabilityStatus(str, Enum):
    REGISTERED = "REGISTERED"
    AVAILABLE = "AVAILABLE"
    IMPLEMENTED = "IMPLEMENTED"
    DRY_RUN_TESTED = "DRY_RUN_TESTED"
    LIVE_EXECUTION_APPROVED = "LIVE_EXECUTION_APPROVED"  # never set in 6.26


class ExecutionState(str, Enum):
    PLANNED = "PLANNED"
    VALIDATED = "VALIDATED"
    DRY_RUN = "DRY_RUN"
    AWAITING_AUTHORIZATION = "AWAITING_AUTHORIZATION"
    EXECUTING = "EXECUTING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    BLOCKED = "BLOCKED"


class ToolDefinition(BaseModel):
    tool_id: str
    tool_name: str
    domain: Domain
    description: str
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_schema: dict[str, Any] = Field(default_factory=dict)
    execution_mode: ExecutionMode = ExecutionMode.DRY_RUN
    permission_level: PermissionLevel = PermissionLevel.READ
    availability_status: AvailabilityStatus = AvailabilityStatus.REGISTERED
    timeout: float = 30.0
    supported_operations: list[str] = Field(default_factory=list)
    provenance_requirements: list[str] = Field(default_factory=list)
    adapter_id: str | None = None
    aliases: list[str] = Field(default_factory=list)
    active_scan: bool = False
    notes: str | None = None


class PlanStep(BaseModel):
    step_id: str
    selected_tool: str
    validated_arguments: dict[str, Any] = Field(default_factory=dict)
    expected_output: str = ""
    dependencies: list[str] = Field(default_factory=list)
    execution_mode: ExecutionMode = ExecutionMode.DRY_RUN
    rationale: str = ""
    operation: str | None = None


class ToolPlan(BaseModel):
    schema_version: str = "tool_plan_v1.0.0"
    request_id: str = Field(default_factory=lambda: uuid4().hex)
    user_intent: str
    domain: Domain | None = None
    assessment_goal: str = ""
    ordered_steps: list[PlanStep] = Field(default_factory=list)
    execution_mode: ExecutionMode = ExecutionMode.DRY_RUN
    rationale: str = ""
    validation_errors: list[str] = Field(default_factory=list)
    rejected: bool = False
    topic_tags: list[str] = Field(default_factory=list)


class NormalizedResult(BaseModel):
    schema_version: str = "normalized_result_v1.0.0"
    assessment_id: str
    request_id: str
    tool_id: str
    domain: Domain
    target_reference: str | None = None
    observation: str
    finding_type: Literal[
        "info",
        "vulnerability",
        "misconfiguration",
        "enrichment",
        "blocked",
        "mock",
        "error",
    ] = "info"
    severity: Literal["info", "low", "medium", "high", "critical", "none"] = "info"
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    source: str
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    execution_status: ExecutionState
    limitations: list[str] = Field(default_factory=list)
    raw_output_ref: str | None = None
    is_mock: bool = False
    is_rag_derived: bool = False
    is_llm_interpretation: bool = False
    human_reviewed: bool = False


class AuditEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: uuid4().hex)
    request_id: str
    assessment_id: str | None = None
    event_type: str
    state: ExecutionState | None = None
    detail: dict[str, Any] = Field(default_factory=dict)
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class StructuredAssessmentReport(BaseModel):
    schema_version: str = "structured_assessment_report_v1.0.0"
    assessment_id: str
    request_id: str
    executive_summary: str
    assessment_scope: dict[str, Any] = Field(default_factory=dict)
    methods_and_tools: list[str] = Field(default_factory=list)
    findings: list[NormalizedResult] = Field(default_factory=list)
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    severity_and_confidence: dict[str, Any] = Field(default_factory=dict)
    limitations: list[str] = Field(default_factory=list)
    remediation: list[str] = Field(default_factory=list)
    execution_and_audit_history: list[AuditEvent] = Field(default_factory=list)
    distinctions: dict[str, Any] = Field(
        default_factory=lambda: {
            "actual_tool_observations": [],
            "mock_results": [],
            "rag_derived_knowledge": [],
            "llm_generated_interpretation": [],
            "human_reviewed_findings": [],
        }
    )
    active_execution_blocked: bool = True
    dry_run_only: bool = True
