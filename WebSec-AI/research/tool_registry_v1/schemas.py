"""Phase 7.3 — typed tool registry and execution classification schemas."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ToolKind(str, Enum):
    REAL_TOOL = "REAL_TOOL"
    MOCK_TOOL = "MOCK_TOOL"
    REPLAY_TOOL = "REPLAY_TOOL"
    OFFLINE_TOOL = "OFFLINE_TOOL"


class ExecutionClassification(str, Enum):
    REAL_LAB_EXECUTION = "REAL_LAB_EXECUTION"
    MOCK_FIXTURE = "MOCK_FIXTURE"
    REPLAYED_ARTIFACT = "REPLAYED_ARTIFACT"
    OFFLINE_TEST = "OFFLINE_TEST"
    NOT_INSTALLED = "NOT_INSTALLED"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"


class Domain(str, Enum):
    NETWORK = "network"
    WEB_APPLICATION = "web_application"
    HOST_OS = "host_os"
    CLOUD = "cloud"
    THREAT_INTELLIGENCE = "threat_intelligence"
    PLATFORM = "platform"
    PASSIVE = "passive"
    RESEARCH = "research"


class ExecutionMode(str, Enum):
    READ_ONLY = "read_only"
    VERSION_ONLY = "version_only"
    AUTHORIZED_LAB = "authorized_lab"
    BLOCKED_DEFAULT = "blocked_default"


class ToolSpec(BaseModel):
    tool_id: str
    tool_name: str
    domain: Domain
    description: str
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_schema: dict[str, Any] = Field(default_factory=dict)
    execution_mode: ExecutionMode = ExecutionMode.BLOCKED_DEFAULT
    execution_status: str = "REGISTERED"
    authorization_requirements: list[str] = Field(default_factory=list)
    timeout: float = 30.0
    resource_limits: dict[str, Any] = Field(default_factory=dict)
    adapter: str
    output_media_types: list[str] = Field(default_factory=lambda: ["application/json", "text/plain"])
    tool_kind: ToolKind
    executable_names: list[str] = Field(default_factory=list)
    version_args: list[str] = Field(default_factory=lambda: ["--version"])
    active_scan: bool = False
    observation_type: str = "generic_tool_result"

    @field_validator("tool_id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not v or not v.replace("_", "").isalnum():
            raise ValueError("invalid_tool_id")
        return v


class LabAuthorization(BaseModel):
    """Explicit lab allowlist required at the execution boundary."""

    approval_ref: str = Field(min_length=1)
    owner: str = Field(min_length=1)
    approved_ips: list[str] = Field(default_factory=list)
    approved_hostnames: list[str] = Field(default_factory=list)
    approved_urls: list[str] = Field(default_factory=list)
    approved_cidrs: list[str] = Field(default_factory=list)
    approved_ports: list[int] = Field(default_factory=list)
    approved_tool_ids: list[str] = Field(default_factory=list)
    permitted_intensity: Literal["passive", "low", "version_only", "offline_probe"] = "version_only"
    excluded_targets: list[str] = Field(default_factory=list)
    allow_real_scanner_execution: bool = False
    max_timeout_seconds: float = 60.0
    notes: str = ""

    def allows_tool(self, tool_id: str) -> bool:
        if not self.approved_tool_ids:
            return False
        return tool_id in self.approved_tool_ids


class SubprocessCapture(BaseModel):
    argv: list[str]
    cwd: str | None = None
    stdout: bytes = b""
    stderr: bytes = b""
    exit_code: int | None = None
    timed_out: bool = False
    started_at: str
    completed_at: str
    duration_ms: float = 0.0
    executable_path: str | None = None
    error: str | None = None


class ToolExecutionResult(BaseModel):
    tool_id: str
    tool_kind: ToolKind
    classification: ExecutionClassification
    ok: bool
    installed: bool | None = None
    version: str | None = None
    executable_path: str | None = None
    target_reference: str | None = None
    approval_ref: str | None = None
    argv: list[str] = Field(default_factory=list)
    stdout: bytes = b""
    stderr: bytes = b""
    exit_code: int | None = None
    timed_out: bool = False
    started_at: str | None = None
    completed_at: str | None = None
    duration_ms: float = 0.0
    normalized: dict[str, Any] = Field(default_factory=dict)
    structured: dict[str, Any] | None = None
    errors: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    is_mock: bool = False
    observation_id: str | None = None
    artifact_ref: str | None = None
    artifact_sha256: str | None = None
    execution_id: str | None = None
    receipt_status: str | None = None

    model_config = ConfigDict(arbitrary_types_allowed=True)


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid4().hex}"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()
