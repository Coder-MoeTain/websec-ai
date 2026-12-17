"""Versioned schemas for Observation Layer v1 (Task 7.2)."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator


SCHEMA_VERSION = "websec_observation_v1.0.0"
ARTIFACT_MANIFEST_VERSION = "artifact_manifest_v1.0.0"
RECEIPT_VERSION = "dual_write_receipt_v1.0.0"

ObservationType = Literal[
    "knowledge_hit_set",
    "knowledge_answer",
    "code_classification",
    "platform_snapshot",
    "dataset_summary",
    "passive_job_event",
    "passive_finding",
    "threshold_calibration",
    "audit_result",
    "ti_record_hit",
    "ti_assessment",
    "network_host",
    "network_port",
    "web_alert",
    "template_match",
    "host_finding",
    "cloud_check",
    "blocked_execution",
    "mock_dry_run",
    "error",
    "verification_result",
    "generic_tool_result",
]


class ExecutionStatus(str, Enum):
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"
    DRY_RUN = "DRY_RUN"
    PARTIAL = "PARTIAL"


ALLOWED_MEDIA_TYPES = frozenset(
    {
        "application/json",
        "application/xml",
        "text/xml",
        "text/plain",
        "text/csv",
        "application/octet-stream",
        "application/sarif+json",
        "application/x-ndjson",
    }
)


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid4().hex}"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Provenance(BaseModel):
    producer: str
    sources: list[dict[str, Any]] = Field(default_factory=list)
    request_hash: str | None = None
    parent_observation_ids: list[str] = Field(default_factory=list)
    idempotency_key: str | None = None


class ArtifactManifest(BaseModel):
    schema_version: str = ARTIFACT_MANIFEST_VERSION
    artifact_ref: str
    sha256: str
    byte_size: int = Field(ge=0)
    media_type: str
    encoding: str | None = "utf-8"
    created_at: str = Field(default_factory=utc_now)
    assessment_id: str | None = None
    execution_id: str | None = None
    tool_id: str | None = None
    provenance: dict[str, Any] = Field(default_factory=dict)
    redaction_class: Literal["none", "partial", "sealed"] = "none"

    @field_validator("media_type")
    @classmethod
    def _media(cls, v: str) -> str:
        mt = (v or "").strip().lower()
        if mt not in ALLOWED_MEDIA_TYPES:
            raise ValueError(f"unsupported_media_type:{mt}")
        return mt

    @field_validator("sha256")
    @classmethod
    def _sha(cls, v: str) -> str:
        h = (v or "").lower().removeprefix("sha256:")
        if len(h) != 64 or any(c not in "0123456789abcdef" for c in h):
            raise ValueError("invalid_sha256")
        return h


class ObservationRecord(BaseModel):
    schema_version: str = SCHEMA_VERSION
    observation_id: str
    assessment_id: str
    execution_id: str
    tool_id: str
    tool_version: str = "websec-agent-tools@research"
    timestamp: str = Field(default_factory=utc_now)
    observation_type: ObservationType
    target_reference: str | None = None
    normalized_data: dict[str, Any] = Field(default_factory=dict)
    raw_artifact_ref: str
    artifact_sha256: str
    execution_status: ExecutionStatus = ExecutionStatus.COMPLETED
    provenance: Provenance
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    errors: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    summary: str | None = None
    is_mock: bool = False
    is_rag_derived: bool = False
    media_type: str | None = None

    @field_validator("artifact_sha256")
    @classmethod
    def _sha(cls, v: str) -> str:
        h = (v or "").lower().removeprefix("sha256:")
        if len(h) != 64:
            raise ValueError("invalid_artifact_sha256")
        return h

    @field_validator("schema_version")
    @classmethod
    def _sv(cls, v: str) -> str:
        if v != SCHEMA_VERSION:
            raise ValueError(f"unsupported_schema_version:{v}")
        return v


class DualWriteStatus(str, Enum):
    SUCCESS = "SUCCESS"
    IDEMPOTENT_REPLAY = "IDEMPOTENT_REPLAY"
    PARTIAL_ARTIFACT_ONLY = "PARTIAL_ARTIFACT_ONLY"
    FAILED = "FAILED"
    INTEGRITY_MISMATCH = "INTEGRITY_MISMATCH"


class DualWriteReceipt(BaseModel):
    schema_version: str = RECEIPT_VERSION
    status: DualWriteStatus
    assessment_id: str
    execution_id: str
    observation_id: str | None = None
    artifact_ref: str | None = None
    artifact_sha256: str | None = None
    idempotency_key: str
    verified_retrievable: bool = False
    errors: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=utc_now)
    journal_path: str | None = None


class DualWriteRequest(BaseModel):
    assessment_id: str = Field(min_length=1, max_length=200)
    execution_id: str | None = None
    tool_id: str = Field(min_length=1, max_length=120)
    tool_version: str = "websec-agent-tools@research"
    observation_type: ObservationType = "generic_tool_result"
    target_reference: str | None = None
    normalized_data: dict[str, Any] = Field(default_factory=dict)
    raw_bytes: bytes
    media_type: str = "application/json"
    encoding: str | None = "utf-8"
    execution_status: ExecutionStatus = ExecutionStatus.COMPLETED
    provenance: Provenance
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    errors: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    summary: str | None = None
    is_mock: bool = False
    is_rag_derived: bool = False
    idempotency_key: str | None = None
    observation_id: str | None = None
