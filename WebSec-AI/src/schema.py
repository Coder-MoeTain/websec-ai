"""Schema checks for WebSec-Dataset records."""

from __future__ import annotations

from typing import Any

from src.constants import CWE_NAMES, LANGUAGES

REQUIRED_FIELDS = (
    "sample_id",
    "language",
    "cwe_id",
    "vulnerability_type",
    "label",
    "source_code",
    "code_location",
    "explanation",
    "remediation",
    "provenance",
    "validation",
)

SUPERVISED_STATUSES = {
    "synthetic_controlled",
    "benchmark_label",
    "sard_metadata",
}


def line_count(source: str) -> int:
    if source == "":
        return 0
    return source.count("\n") + (0 if source.endswith("\n") else 1)


def validate_record(record: dict[str, Any], *, assign_id: bool = False) -> list[str]:
    """Return hard-failure reasons. An empty list means the record is schema-valid."""
    errors: list[str] = []
    for field in REQUIRED_FIELDS:
        if field not in record:
            errors.append(f"missing field: {field}")
    if errors:
        return errors

    if not isinstance(record["sample_id"], str) or not record["sample_id"].strip():
        errors.append("sample_id must be a non-empty string")
    if record["language"] not in LANGUAGES:
        errors.append(f"unsupported language: {record['language']!r}")
    if record["cwe_id"] not in CWE_NAMES:
        errors.append(f"unsupported cwe_id: {record['cwe_id']!r}")
    elif record["vulnerability_type"] != CWE_NAMES[record["cwe_id"]]:
        errors.append("vulnerability_type does not match cwe_id")
    if record["label"] not in (0, 1, None):
        errors.append("label must be 0, 1, or null")
    if not isinstance(record["source_code"], str) or not record["source_code"].strip():
        errors.append("source_code is empty")
    if not isinstance(record["explanation"], str) or not record["explanation"].strip():
        errors.append("explanation is empty")
    if not isinstance(record["remediation"], str) or not record["remediation"].strip():
        errors.append("remediation is empty")

    errors.extend(_location_errors(record.get("code_location"), record.get("source_code", "")))
    errors.extend(_provenance_errors(record.get("provenance")))
    errors.extend(_validation_errors(record.get("validation")))
    if "supervision_eligible" in record and not isinstance(record["supervision_eligible"], bool):
        errors.append("supervision_eligible must be a boolean when present")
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
    total = line_count(source) if isinstance(source, str) else 0
    if total and end > total:
        return [f"code_location end_line {end} exceeds source length {total}"]
    return []


def _provenance_errors(provenance: Any) -> list[str]:
    if not isinstance(provenance, dict):
        return ["provenance must be an object"]
    source = provenance.get("source")
    if not isinstance(source, str) or not source.strip():
        return ["provenance.source must be a non-empty string"]
    if "source_reference" not in provenance:
        return ["provenance.source_reference is required"]
    reference = provenance.get("source_reference")
    if reference is not None and not isinstance(reference, str):
        return ["provenance.source_reference must be a string or null"]
    return []


def _validation_errors(validation: Any) -> list[str]:
    if not isinstance(validation, dict):
        return ["validation must be an object"]
    status = validation.get("status")
    method = validation.get("method")
    if not isinstance(status, str) or not status.strip():
        return ["validation.status must be a non-empty string"]
    if method is not None and not isinstance(method, str):
        return ["validation.method must be a string or null"]
    return []


def supervision_allowed(record: dict[str, Any]) -> bool:
    if record.get("supervision_eligible") is not True:
        return False
    if record.get("label") not in (0, 1):
        return False
    status = (record.get("validation") or {}).get("status")
    if status not in SUPERVISED_STATUSES:
        return False
    if record.get("label_conflict") is True:
        return False
    return True
