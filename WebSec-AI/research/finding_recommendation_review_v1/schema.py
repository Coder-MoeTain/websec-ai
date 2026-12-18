"""Annotation schema for independent human review (Phase 8.9D)."""

from __future__ import annotations

from typing import Any, Literal, get_args

PACKAGE_SCHEMA_VERSION = "websec_finding_rec_blinded_case_v1.0.0"
RESPONSE_SCHEMA_VERSION = "websec_finding_rec_reviewer_response_v1.0.0"
ADJUDICATION_SCHEMA_VERSION = "websec_finding_rec_adjudication_v1.0.0"
AUTHOR_LABELS_SCHEMA_VERSION = "websec_finding_rec_author_labels_v1.0.0"

ReviewerJudgment = Literal[
    "correct_recommendation",
    "incorrect_recommendation",
    "acceptable_abstention",
    "insufficient_evidence",
]

Confidence = Literal["low", "medium", "high"]

AdjudicationOutcome = Literal[
    "uphold_reviewer_consensus",
    "uphold_reviewer_01",
    "uphold_reviewer_02",
    "override_with_rationale",
    "defer",
    "PENDING",
]


ANNOTATION_SCHEMA: dict[str, Any] = {
    "package_schema_version": PACKAGE_SCHEMA_VERSION,
    "response_schema_version": RESPONSE_SCHEMA_VERSION,
    "adjudication_schema_version": ADJUDICATION_SCHEMA_VERSION,
    "author_labels_schema_version": AUTHOR_LABELS_SCHEMA_VERSION,
    "blinded_case_fields": [
        "case_id",
        "split",
        "priority",
        "finding_description",
        "finding_id",
        "scanner_source",
        "asset",
        "evidence_references",
        "evidence_sufficiency",
        "system_recommended_tool_id",
        "system_abstention",
        "system_out_of_scope",
        "system_recommendation_status",
        "system_recommendation_reason",
        "available_tool_ids",
        "reviewer_prompt",
    ],
    "forbidden_in_blinded_package": [
        "expected_decision",
        "expected_category",
        "preferred_tool_ids",
        "acceptable_tool_ids",
        "case_kind",
        "category_label",
        "injected_model_response",
        "expert_reviewed",
        "author_notes_with_gold",
    ],
    "reviewer_response_fields": {
        "case_id": "string (required)",
        "reviewer_slot_id": "reviewer_slot_01 | reviewer_slot_02 | …",
        "judgment": list(get_args(ReviewerJudgment)),
        "reviewer_rationale": "string (required, non-empty)",
        "confidence": list(get_args(Confidence)),
        "suggested_tool_id_if_incorrect": "optional registry tool_id or null",
        "evidence_sufficient": "bool | null",
        "out_of_scope_agree": "bool | null",
        "completed": "bool",
        "completed_at": "ISO-8601 or null",
        "reviewer_display_name": "optional; leave blank until real reviewer assigned",
    },
    "adjudication_fields": {
        "case_id": "string",
        "outcome": list(get_args(AdjudicationOutcome)),
        "adjudicator_rationale": "string",
        "final_judgment": "ReviewerJudgment | null",
        "completed": "bool",
        "note": "Separate from initial reviewer decisions; do not backfill into reviewer files",
    },
    "constraints": [
        "Do not reveal author-intended / gold labels to reviewers.",
        "Do not fabricate reviewer identities or judgments.",
        "Do not claim human validation until real reviewers complete reviews.",
        "Support at least two independent reviewer records per case.",
        "Preserve author-intended labels in a separate sealed file.",
    ],
}


def empty_reviewer_response(case_id: str, reviewer_slot_id: str) -> dict[str, Any]:
    return {
        "schema_version": RESPONSE_SCHEMA_VERSION,
        "case_id": case_id,
        "reviewer_slot_id": reviewer_slot_id,
        "judgment": None,
        "reviewer_rationale": None,
        "confidence": None,
        "suggested_tool_id_if_incorrect": None,
        "evidence_sufficient": None,
        "out_of_scope_agree": None,
        "completed": False,
        "completed_at": None,
        "reviewer_display_name": None,
        "assignment_status": "UNASSIGNED",
    }


def empty_adjudication(case_id: str) -> dict[str, Any]:
    return {
        "schema_version": ADJUDICATION_SCHEMA_VERSION,
        "case_id": case_id,
        "outcome": "PENDING",
        "adjudicator_rationale": None,
        "final_judgment": None,
        "completed": False,
        "completed_at": None,
        "adjudicator_display_name": None,
        "assignment_status": "UNASSIGNED",
        "note": "Adjudication is recorded separately from initial reviewer decisions.",
    }
