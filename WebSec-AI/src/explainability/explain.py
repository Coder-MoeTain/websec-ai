"""Explanations limited to evidence found in the supplied source."""

from __future__ import annotations

from typing import Any

from src.analysis.dataflow.flow import assignment_flow


def explain_record(record: dict[str, Any], model_confidence: float | None = None) -> dict[str, Any]:
    cwe_id = (record.get("cwe_labels") or [None])[0]
    flow = assignment_flow(record.get("source_code") or "", record.get("language") or "", cwe_id)
    evidence = []
    for item in flow.get("sink_lines") or []:
        line_no = int(item["line"])
        lines = (record.get("source_code") or "").splitlines()
        if 1 <= line_no <= len(lines):
            evidence.append({"line": line_no, "text": lines[line_no - 1].strip()[:160]})
    if evidence:
        reason = "A project heuristic found the listed lines in this snippet. The lines are not a verified data-flow proof."
    else:
        reason = "No heuristic sink line was found in this snippet. That absence is not a claim that the code is secure."
    return {
        "sample_id": record.get("sample_id"),
        "cwe_labels": record.get("cwe_labels") or [],
        "vulnerability_label": record.get("vulnerability_label"),
        "verification_status": record.get("verification_status"),
        "evidence": evidence,
        "data_flow_available": bool(flow.get("available")),
        "data_flow_reason": flow.get("reason"),
        "model_confidence": model_confidence,
        "model_confidence_is_verification": False,
        "reason": reason,
        "remediation": record.get("remediation"),
    }
