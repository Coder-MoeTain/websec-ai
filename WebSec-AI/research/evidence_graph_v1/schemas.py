"""Typed Evidence Graph entities and relationships (Task 7.5)."""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field

from research.evidence_graph_v1.ids import stable_id


SCHEMA_VERSION = "websec_evidence_graph_v1.0.0"
NORMALIZATION_VERSION = "phase75_normalize_v1.0.0"


class NodeType(str, Enum):
    AssessmentRun = "AssessmentRun"
    ToolExecution = "ToolExecution"
    Asset = "Asset"
    Service = "Service"
    Endpoint = "Endpoint"
    ScannerAlert = "ScannerAlert"
    CandidateFinding = "CandidateFinding"
    EvidenceArtifact = "EvidenceArtifact"
    Observation = "Observation"
    HumanReview = "HumanReview"


class RelType(str, Enum):
    EXECUTED_BY = "EXECUTED_BY"  # AssessmentRun -> ToolExecution
    TARGETED = "TARGETED"  # ToolExecution -> Asset|Endpoint
    OBSERVED_ON = "OBSERVED_ON"  # Observation|Alert|Finding -> Asset|Service|Endpoint
    SUPPORTED_BY = "SUPPORTED_BY"  # Finding -> Alert|Artifact|Observation
    DERIVED_FROM = "DERIVED_FROM"  # Finding|Alert -> Observation|Artifact|Execution
    RELATED_TO = "RELATED_TO"  # Finding <-> Finding (evidence-aware, not wording-only)
    DUPLICATE_OF = "DUPLICATE_OF"  # Alert|Finding -> canonical peer
    CONTRADICTED_BY = "CONTRADICTED_BY"  # Finding -> evidence/finding
    REVIEWED_AS = "REVIEWED_AS"  # Finding -> HumanReview


VerificationStatus = Literal[
    "scanner_reported",
    "agent_extracted",
    "evidence_supported",
    "insufficient_evidence",
    "contradicted",
    "human_confirmed",
    "false_positive",
    "needs_investigation",
    "pending_human_review",
]


class ProvenanceBlock(BaseModel):
    source_execution_id: str | None = None
    artifact_ref: str | None = None
    artifact_sha256: str | None = None
    observation_id: str | None = None
    evidence_span: str | None = None
    evidence_fingerprint: str | None = None
    normalization_version: str = NORMALIZATION_VERSION
    graph_created_at: str | None = None
    producer: str = "evidence_graph_v1"
    notes: list[str] = Field(default_factory=list)


class GraphNode(BaseModel):
    node_id: str
    node_type: NodeType
    attributes: dict[str, Any] = Field(default_factory=dict)
    provenance: ProvenanceBlock = Field(default_factory=ProvenanceBlock)


class GraphEdge(BaseModel):
    edge_id: str
    rel_type: RelType
    src_id: str
    dst_id: str
    attributes: dict[str, Any] = Field(default_factory=dict)
    provenance: ProvenanceBlock = Field(default_factory=ProvenanceBlock)


def make_edge_id(rel: RelType, src: str, dst: str, *extra: Any) -> str:
    return stable_id("edge", rel.value, src, dst, *extra)


# --- Convenience typed attribute contracts (documented; stored in attributes) ---

class AssessmentRunAttrs(BaseModel):
    assessment_id: str
    target: str
    approval_ref: str | None = None
    experiment_label: str | None = None


class ToolExecutionAttrs(BaseModel):
    tool_id: str
    classification: str
    version: str | None = None
    exit_code: int | None = None
    started_at: str | None = None
    completed_at: str | None = None
    argv: list[str] = Field(default_factory=list)
    is_mock: bool = False
    receipt_status: str | None = None


class AssetAttrs(BaseModel):
    asset_key: str
    host: str | None = None
    port: int | None = None
    scheme: str | None = None


class ServiceAttrs(BaseModel):
    service_key: str
    protocol: str | None = None
    product: str | None = None


class EndpointAttrs(BaseModel):
    url: str
    method: str | None = None
    path: str | None = None


class ScannerAlertAttrs(BaseModel):
    scanner: str
    alert_key: str
    title: str
    severity: str | None = None
    confidence: str | float | None = None
    plugin_or_template: str | None = None
    matcher_name: str | None = None
    affected_url: str | None = None
    raw_line_index: int | None = None
    is_exact_duplicate: bool = False
    identity_basis: str | None = None


class CandidateFindingAttrs(BaseModel):
    finding_key: str
    title: str
    severity: str | None = None
    confidence: float | None = None
    verification_status: VerificationStatus = "scanner_reported"
    identity_basis: str
    underlying_hypothesis: str | None = None
    source_scanners: list[str] = Field(default_factory=list)
    merge_justification: str | None = None


class EvidenceArtifactAttrs(BaseModel):
    artifact_ref: str
    sha256: str
    byte_size: int | None = None
    media_hint: str | None = None


class ObservationAttrs(BaseModel):
    observation_id: str
    tool_id: str | None = None


class HumanReviewAttrs(BaseModel):
    case_id: str
    status: VerificationStatus = "pending_human_review"
    pending_human_review: bool = True
    human_confirmed: bool = False
    false_positive: bool | None = None
