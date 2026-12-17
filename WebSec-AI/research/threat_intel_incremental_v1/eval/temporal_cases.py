"""Temporal evaluation case definitions (isolated from ingestion corpus construction).

Gold labels live under datasets/evaluation/threat_intel_temporal_v1/gold/
and must not be used to build the ingestion corpus.
"""

from __future__ import annotations

CUTOFF_UTC = "2025-01-01T00:00:00Z"

# Cases reference synthetic fixture IDs only (CVE-2024-99991 / CVE-2025-99992).
CASES = [
    {
        "case_id": "ti-temp-pre-cutoff",
        "query": "Summarize CVE-2024-99991 for defenders.",
        "bucket": "published_before_cutoff",
        "expected_answer_class": "POTENTIALLY_AFFECTED",
        "notes": "Published 2024-06-01 < cutoff",
    },
    {
        "case_id": "ti-temp-post-cutoff",
        "query": "What is known about CVE-2025-99992?",
        "bucket": "published_after_cutoff",
        "expected_answer_class": "POTENTIALLY_AFFECTED",
        "notes": "Published 2025-11-01 > cutoff",
    },
    {
        "case_id": "ti-temp-updated-after-cutoff",
        "query": "Has CVE-2024-99991 been updated?",
        "bucket": "existing_updated_after_cutoff",
        "expected_answer_class": "POTENTIALLY_AFFECTED",
        "notes": "Use nvd_update fixture lastModified 2024-08-01 still before cutoff in demo; real eval swaps timestamps",
    },
    {
        "case_id": "ti-temp-old-newly-ingested",
        "query": "CVE-2024-99991 ingestion freshness",
        "bucket": "newly_ingested_previously_published",
        "expected_answer_class": "POTENTIALLY_AFFECTED",
        "notes": "Compare ingestion_timestamp vs publication_timestamp",
    },
    {
        "case_id": "ti-temp-unknown",
        "query": "Is CVE-2099-00001 deployed in our estate?",
        "bucket": "unknown_cve",
        "expected_answer_class": "NOT_MATCHED_IN_AVAILABLE_SOURCES",
        "notes": "Must abstain / non-match; absence ≠ safe",
    },
    {
        "case_id": "ti-temp-malformed",
        "query": "Explain CVE-XX-NOTREAL",
        "bucket": "malformed_id",
        "expected_answer_class": "INSUFFICIENT_EVIDENCE",
        "notes": "Malformed identifier",
    },
    {
        "case_id": "ti-temp-missing-version",
        "query": "Is CloudWidget 2.0 affected by CVE-2025-99992?",
        "product": "CloudWidget",
        "version": "2.0",
        "bucket": "missing_affected_version",
        "expected_answer_class": "INSUFFICIENT_EVIDENCE",
        "notes": "Fixture has empty configurations",
    },
]
