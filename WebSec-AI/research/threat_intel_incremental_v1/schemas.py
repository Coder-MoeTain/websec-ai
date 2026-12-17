"""Normalized vulnerability record schema for research TI incremental RAG."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

ValidationStatus = Literal[
    "pending_validation",
    "validated",
    "conflicting",
    "insufficient_evidence",
    "retracted",
    "quarantined",
]

ProvenanceClass = Literal[
    "externally_sourced",
    "source_derived_normalized",
    "researcher_authored_annotation",
    "synthetic_test_data",
]

AnswerClass = Literal[
    "CONFIRMED_IN_SOURCE",
    "POTENTIALLY_AFFECTED",
    "NOT_MATCHED_IN_AVAILABLE_SOURCES",
    "INSUFFICIENT_EVIDENCE",
    "CONFLICTING_EVIDENCE",
]


class CvssData(BaseModel):
    version: str | None = None
    vector: str | None = None
    base_score: float | None = None
    base_severity: str | None = None
    source: str | None = None


class AffectedProduct(BaseModel):
    vendor: str | None = None
    product: str | None = None
    version: str | None = None
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None
    cpe: str | None = None


class ReferenceLink(BaseModel):
    url: str
    tags: list[str] = Field(default_factory=list)
    source: str | None = None


class TransformationStep(BaseModel):
    step: str
    timestamp_utc: str
    detail: str | None = None


class VulnRecord(BaseModel):
    """Normalized vulnerability record — missing fields stay null (never fabricated)."""

    schema_version: str = "ti_vuln_record_v1.0.0"
    canonical_id: str
    source_identifier: str
    source_url: str | None = None
    source_publisher: str | None = None
    source_publication_timestamp: str | None = None
    source_modification_timestamp: str | None = None
    ingestion_timestamp: str
    ingestion_batch_id: str | None = None
    description: str | None = None
    cwe_ids: list[str] = Field(default_factory=list)
    cvss: list[CvssData] = Field(default_factory=list)
    affected_products: list[AffectedProduct] = Field(default_factory=list)
    references: list[ReferenceLink] = Field(default_factory=list)
    kev_status: bool | None = None
    kev_date_added: str | None = None
    kev_required_action: str | None = None
    source_record_hash: str
    normalized_record_hash: str
    record_version: int = 1
    supersedes: str | None = None
    superseded_by: str | None = None
    validation_status: ValidationStatus = "pending_validation"
    provenance_class: ProvenanceClass = "source_derived_normalized"
    is_current: bool = True
    retracted: bool = False
    conflict_notes: list[str] = Field(default_factory=list)
    missing_fields: list[str] = Field(default_factory=list)
    transformation_history: list[TransformationStep] = Field(default_factory=list)
    researcher_annotations: dict[str, Any] = Field(default_factory=dict)
    raw_source_keys: list[str] = Field(default_factory=list)

    def retrieval_text(self) -> str:
        parts = [
            self.canonical_id,
            self.description or "",
            " ".join(self.cwe_ids),
            " ".join(
                filter(
                    None,
                    [
                        *(p.vendor for p in self.affected_products),
                        *(p.product for p in self.affected_products),
                    ],
                )
            ),
            "KEV" if self.kev_status else "",
        ]
        return " ".join(p for p in parts if p)[:8000]


class IngestRequest(BaseModel):
    sources: list[str] = Field(default_factory=lambda: ["nvd", "cisa_kev"])
    cve_ids: list[str] | None = None
    since_modified: str | None = None
    max_results: int = Field(default=50, ge=1, le=500)
    dry_run: bool = False
    use_live_network: bool = False  # default mock/offline; live requires explicit flag


class RetrieveRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=20_000)
    top_k: int = Field(default=5, ge=1, le=50)
    include_non_validated: bool = False
    cve_id: str | None = None
    product: str | None = None
    cwe_id: str | None = None


class AgentAssessRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=20_000)
    product: str | None = None
    version: str | None = None
    use_llm: bool = False  # FROZEN LLM only if explicitly requested + env gate
