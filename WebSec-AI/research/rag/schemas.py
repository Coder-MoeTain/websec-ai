"""Typed schemas for RAG + Evidence Verification V1 responses."""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class RetrievalMethod(str, Enum):
    EXACT_ID = "exact_id"
    KEYWORD = "keyword"
    TFIDF = "tfidf"
    SEMANTIC = "tfidf"  # V1 semantic = TF-IDF lexical vectors
    METADATA_FILTER = "metadata_filter"
    UNSW_ID = "unsw_id"


class VerificationStatus(str, Enum):
    VERIFIED = "verified"
    PARTIAL = "partial"
    UNSUPPORTED = "unsupported"
    CONTRADICTED = "contradicted"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    NO_CLAIMS = "no_claims"
    CONFLICTING_EVIDENCE = "conflicting_evidence"


class SourceReference(BaseModel):
    dataset: str
    source_record_id: str | None = None
    record_id: str | None = None
    path: str | None = None
    authority: str | None = None
    collection: str | None = None


class EvidenceItem(BaseModel):
    doc_id: str
    source: str
    record_identifier: str | None = None
    source_reference: SourceReference
    evidence_fields: dict[str, Any] = Field(default_factory=dict)
    text_excerpt: str = ""
    retrieval_method: str
    matched_id: str | None = None
    score: float = 0.0
    labels: dict[str, Any] = Field(default_factory=dict)

    @field_validator("text_excerpt")
    @classmethod
    def _cap_excerpt(cls, value: str) -> str:
        return (value or "")[:1200]


class RetrievalMetadata(BaseModel):
    query: str
    query_ids: list[str] = Field(default_factory=list)
    top_k: int = 5
    index_dir: str | None = None
    index_manifest: dict[str, Any] = Field(default_factory=dict)
    methods_used: list[str] = Field(default_factory=list)
    filters: dict[str, Any] = Field(default_factory=dict)
    n_hits: int = 0
    exact_id_priority: bool = True
    read_only: bool = True


class ConfidenceBasis(BaseModel):
    basis: Literal[
        "exact_id_match",
        "retrieved_authority",
        "partial_retrieval",
        "model_reasoning_only",
        "insufficient_evidence",
        "conflicting_evidence",
        "verification_passed",
        "verification_failed",
    ]
    details: str = ""
    supporting_doc_ids: list[str] = Field(default_factory=list)


class RagResponse(BaseModel):
    """Structured RAG V1 response contract."""

    answer: str
    evidence: list[EvidenceItem] = Field(default_factory=list)
    source_references: list[SourceReference] = Field(default_factory=list)
    verification_status: VerificationStatus
    confidence_basis: ConfidenceBasis
    uncertainty: list[str] = Field(default_factory=list)
    retrieval_metadata: RetrievalMetadata
    verification_details: dict[str, Any] = Field(default_factory=dict)
    facts_vs_reasoning: dict[str, Any] = Field(
        default_factory=lambda: {
            "retrieved_facts": [],
            "model_reasoning": None,
            "fabricated_ids_blocked": [],
        }
    )
    safety: dict[str, Any] = Field(
        default_factory=lambda: {
            "read_only_retrieval": True,
            "tool_execution_claimed": False,
            "unauthorized_scan": False,
        }
    )
    request_id: str | None = None
    retrieval_telemetry: dict[str, Any] | None = None
    provenance_trace: dict[str, Any] | None = None
    schema_version: str = "rag_v1.1.0"

    def model_dump_json_safe(self) -> dict[str, Any]:
        return self.model_dump(mode="json")


class RetrieveRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=20_000)
    top_k: int = Field(default=5, ge=1, le=50)
    sources: list[str] | None = None
    require_exact_ids: bool = False


class VerifyRequest(BaseModel):
    completion: str = Field(..., min_length=0, max_length=100_000)
    query: str | None = Field(default=None, max_length=20_000)
    top_k: int = Field(default=5, ge=1, le=50)
    retrieved: list[dict[str, Any]] | None = None


class QueryRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=20_000)
    top_k: int = Field(default=5, ge=1, le=50)
    sources: list[str] | None = None
    generate: bool = False
    max_new_tokens: int = Field(default=360, ge=16, le=2048)
    model_variant: Literal["sft", "base"] = "sft"
