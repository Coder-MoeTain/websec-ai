"""Build dataset records with a consistent shape."""

from __future__ import annotations

from typing import Any

from src.constants import CWE_NAMES, REMEDIATION


def make_record(
    *,
    sample_id: str,
    language: str,
    cwe_id: str,
    label: int | None,
    source_code: str,
    explanation: str,
    provenance_source: str,
    source_reference: str | None,
    validation_status: str,
    validation_method: str | None,
    project_id: str,
    group_id: str,
    supervision_eligible: bool,
    code_location: dict[str, int] | None = None,
    remediation: str | None = None,
    extra_provenance: dict[str, Any] | None = None,
    extra_validation: dict[str, Any] | None = None,
    pair_id: str | None = None,
    synthetic: bool = False,
) -> dict[str, Any]:
    if cwe_id not in CWE_NAMES:
        vulnerability_type = extra_provenance.get("vulnerability_type", cwe_id) if extra_provenance else cwe_id
    else:
        vulnerability_type = CWE_NAMES[cwe_id]
    provenance: dict[str, Any] = {
        "source": provenance_source,
        "source_reference": source_reference,
        "project_id": project_id,
        "group_id": group_id,
        "real_world": False if synthetic or provenance_source.startswith("synthetic") else extra_provenance.get("real_world", False) if extra_provenance else False,
    }
    if synthetic:
        provenance["synthetic"] = True
        provenance["real_world"] = False
    if pair_id:
        provenance["pair_id"] = pair_id
    if extra_provenance:
        for key, value in extra_provenance.items():
            if key not in provenance:
                provenance[key] = value
    validation: dict[str, Any] = {"status": validation_status, "method": validation_method}
    if extra_validation:
        validation.update(extra_validation)
    if code_location is None:
        lines = source_code.count("\n") + (0 if source_code.endswith("\n") or source_code == "" else 1)
        if lines:
            code_location = {"start_line": 1, "end_line": lines}
    record: dict[str, Any] = {
        "sample_id": sample_id,
        "language": language,
        "cwe_id": cwe_id,
        "vulnerability_type": vulnerability_type if cwe_id in CWE_NAMES else provenance.get("vulnerability_type", cwe_id),
        "label": label,
        "source_code": source_code if source_code.endswith("\n") else source_code + "\n",
        "code_location": code_location,
        "explanation": explanation,
        "remediation": remediation or REMEDIATION.get(cwe_id, "See the source record; no remediation was extracted."),
        "provenance": provenance,
        "validation": validation,
        "supervision_eligible": supervision_eligible,
        "synthetic": synthetic,
    }
    if cwe_id in CWE_NAMES:
        record["vulnerability_type"] = CWE_NAMES[cwe_id]
    return record


def focus_location(source_code: str, focus: str) -> dict[str, int]:
    lines = source_code.splitlines() or [""]
    for index, line in enumerate(lines, start=1):
        if focus in line:
            return {"start_line": index, "end_line": index}
    total = len(lines)
    return {"start_line": 1, "end_line": total}
