"""Typed AgentAuthorization — separate from ToolProposal / LLM output."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

ActionClass = Literal[
    "detect",
    "version_only",
    "network_discovery",
    "passive_web",
    "template_web_safe",
    "host_audit",
    "cloud_posture",
    "offline_probe",
]


class AgentAuthorization(BaseModel):
    """Independent execution permission. Never emitted by the model as a grant."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "websec_agent_authorization_v1.0.0"
    authorization_id: str = Field(min_length=1)
    approval_ref: str = Field(min_length=1)
    owner: str = Field(min_length=1)
    issuer: str = Field(min_length=1)
    session_id: str = Field(min_length=1)
    approved_ips: list[str] = Field(default_factory=list)
    approved_hostnames: list[str] = Field(default_factory=list)
    approved_urls: list[str] = Field(default_factory=list)
    approved_cidrs: list[str] = Field(default_factory=list)
    approved_ports: list[int] = Field(default_factory=list)
    approved_tool_ids: list[str] = Field(default_factory=list)
    permitted_action_classes: list[ActionClass] = Field(default_factory=list)
    permitted_intensity: Literal["passive", "low", "version_only", "offline_probe"] = "passive"
    excluded_targets: list[str] = Field(default_factory=list)
    allow_real_scanner_execution: bool = False
    max_timeout_seconds: float = 120.0
    max_tool_invocations: int = 6
    max_wall_seconds: float = 1800.0
    max_stdout_bytes: int = 20_000_000
    expires_at: str = Field(min_length=1)
    revoked: bool = False
    revoked_at: str | None = None
    revoke_reason: str | None = None
    created_at: str
    user_approval_provenance: dict[str, Any] = Field(default_factory=dict)
    notes: str = ""
    invocations_used: int = 0

    @field_validator("schema_version")
    @classmethod
    def _ver(cls, v: str) -> str:
        if v != "websec_agent_authorization_v1.0.0":
            raise ValueError("unsupported_authorization_schema")
        return v

    def is_expired(self, *, now: datetime | None = None) -> bool:
        ts = now or datetime.now(timezone.utc)
        exp = datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return ts >= exp

    def to_lab_authorization(self):
        """Project to Phase 7.3 LabAuthorization for adapter boundary."""
        from research.tool_registry_v1.schemas import LabAuthorization

        return LabAuthorization(
            approval_ref=self.approval_ref,
            owner=self.owner,
            approved_ips=list(self.approved_ips),
            approved_hostnames=list(self.approved_hostnames),
            approved_urls=list(self.approved_urls),
            approved_cidrs=list(self.approved_cidrs),
            approved_ports=list(self.approved_ports),
            approved_tool_ids=list(self.approved_tool_ids),
            permitted_intensity=self.permitted_intensity,
            excluded_targets=list(self.excluded_targets),
            allow_real_scanner_execution=self.allow_real_scanner_execution,
            max_timeout_seconds=self.max_timeout_seconds,
            notes=f"session={self.session_id}; authz={self.authorization_id}",
        )
