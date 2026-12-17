"""WebSec-Dataset v2 record schema.

v1 records stay valid under ``src.schema``. This module checks the versioned
v2 record and does not rewrite v1 files.
"""

from __future__ import annotations

from typing import Any

from src.constants import CWE_NAMES, LANGUAGES

DATASET_VERSION = "2.0.0"

REQUIRED_FIELDS = (
    "sample_id",
    "language",
    "source_code",
    "vulnerability_label",
    "cwe_labels",
    "vulnerability_type",
    "code_location",
    "source_location",
    "source_project",
    "source_repository",
    "source_revision",
    "original_sample_id",
    "provenance_type",
    "license",
    "annotation_method",
    "annotation_confidence",
    "verification_status",
    "explanation",
    "remediation",
    "related_sample_ids",
    "split_group_id",
    "dataset_version",
)

PROVENANCE_TYPES = {"public_benchmark", "public_repository", "synthetic", "manually_reviewed"}
VERIFICATION_STATES = {"verified", "partially_verified", "unverified", "rejected", "conflicting"}


def validate_v2(record: dict[str, Any]) -> list[str]:
    """Return hard-failure reasons. Unknown CWE lists are valid when declared unknown."""
    errors: list[str] = []
    for field in REQUIRED_FIELDS:
        if field not in record:
            errors.append(f"missing field: {field}")
    if errors:
        return errors
    if record["dataset_version"] != DATASET_VERSION:
        errors.append("dataset_version is not 2.0.0")
    if record["language"] not in LANGUAGES:
        errors.append(f"unsupported language: {record['language']!r}")
    if not isinstance(record["source_code"], str) or not record["source_code"].strip():
        errors.append("source_code is empty")
    if record["vulnerability_label"] not in (0, 1, None):
        errors.append("vulnerability_label must be 0, 1, or null")
    labels = record["cwe_labels"]
    if not isinstance(labels, list) or any(not isinstance(item, str) for item in labels):
        errors.append("cwe_labels must be a list of strings")
    else:
        unknown = [item for item in labels if item not in CWE_NAMES]
        if unknown:
            errors.append(f"cwe_labels contain unsupported ids: {unknown}")
        if not labels and record["vulnerability_type"] != "unknown":
            errors.append("an empty cwe_labels list requires vulnerability_type 'unknown'")
    if record["provenance_type"] not in PROVENANCE_TYPES:
        errors.append(f"invalid provenance_type: {record['provenance_type']!r}")
    if record["verification_status"] not in VERIFICATION_STATES:
        errors.append(f"invalid verification_status: {record['verification_status']!r}")
    if record["annotation_confidence"] is not None:
        confidence = record["annotation_confidence"]
        if not isinstance(confidence, (int, float)) or not 0 <= float(confidence) <= 1:
            errors.append("annotation_confidence must be null or a number from 0 to 1")
    if not isinstance(record["related_sample_ids"], list):
        errors.append("related_sample_ids must be a list")
    errors.extend(_location_errors(record.get("code_location"), record.get("source_code", "")))
    return errors


def _location_errors(location: Any, source: str) -> list[str]:
    if location is None:
        return []
    if not isinstance(location, dict):
        return ["code_location must be an object or null"]
    start = location.get("start_line")
    end = location.get("end_line")
    if not isinstance(start, int) or not isinstance(end, int):
        return ["code_location start_line and end_line must be integers"]
    if start < 1 or end < start:
        return ["code_location lines are out of order"]
    line_count = 0 if source == "" else source.count("\n") + (0 if source.endswith("\n") else 1)
    if line_count and end > line_count:
        return ["code_location extends past the source"]
    return []


def supervised_v2(record: dict[str, Any]) -> bool:
    """True when the record may enter a supervised split.

    Unknown labels and conflicting or unverified records stay out. An empty
    CWE list is unknown and is not treated as the secure class.
    """
    if record.get("vulnerability_label") not in (0, 1):
        return False
    if record.get("verification_status") not in {"verified", "partially_verified"}:
        return False
    if not record.get("cwe_labels"):
        return False
    return bool(record.get("supervision_eligible", False))
