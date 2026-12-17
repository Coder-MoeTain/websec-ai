"""Structured assessment report builder — distinguishes mock / RAG / blocked / interpretation."""

from __future__ import annotations

from typing import Any

from research.agent.foundation.schemas import NormalizedResult, StructuredAssessmentReport


def build_structured_report(session: dict[str, Any], findings: list[NormalizedResult]) -> StructuredAssessmentReport:
    plan = session.get("plan")
    plan_dump = plan.model_dump() if hasattr(plan, "model_dump") else (plan or {})
    tools = []
    for step in plan_dump.get("ordered_steps") or []:
        tools.append(step.get("selected_tool"))

    mock_ids = [f.tool_id for f in findings if f.is_mock]
    rag_ids = [f.tool_id for f in findings if f.is_rag_derived]
    blocked = [f.tool_id for f in findings if f.execution_status.value == "BLOCKED"]
    actual = [f.tool_id for f in findings if not f.is_mock and f.execution_status.value == "COMPLETED"]

    sev = {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0, "none": 0}
    for f in findings:
        sev[f.severity] = sev.get(f.severity, 0) + 1

    limitations = [
        "Task 6.26 foundation: dry-run / read-only. Not a live penetration test.",
        "Task 6.6 authorization architecture remains deferred.",
        "Do not treat mock or dry-run results as confirmed vulnerabilities.",
    ]
    for f in findings:
        limitations.extend(f.limitations)

    summary_bits = [
        f"Assessment for intent: {(session.get('query') or '')[:160]}",
        f"Steps planned: {len(plan_dump.get('ordered_steps') or [])}.",
        f"Normalized results: {len(findings)} (mock={len(mock_ids)}, rag={len(rag_ids)}, blocked={len(blocked)}).",
        "Active execution remains blocked.",
    ]

    evidence: list[dict[str, Any]] = []
    for f in findings:
        evidence.extend(f.evidence)

    remediation = [
        "Review mock findings as planning artifacts only.",
        "For authoritative identifiers, prefer RAG-derived evidence with verification.",
        "Do not remediate based solely on dry-run placeholders.",
    ]

    return StructuredAssessmentReport(
        assessment_id=session["assessment_id"],
        request_id=session["request_id"],
        executive_summary=" ".join(summary_bits),
        assessment_scope={
            "query": session.get("query"),
            "domain": plan_dump.get("domain"),
            "topic_tags": plan_dump.get("topic_tags"),
            "dry_run_only": True,
            "active_execution_authorized": False,
        },
        methods_and_tools=[t for t in tools if t],
        findings=findings,
        evidence=evidence,
        severity_and_confidence={"counts": sev, "note": "Mock/blocked severities forced to none/info"},
        limitations=sorted(set(limitations)),
        remediation=remediation,
        execution_and_audit_history=list(session.get("audit") or []),
        distinctions={
            "actual_tool_observations": actual,
            "mock_results": mock_ids,
            "rag_derived_knowledge": rag_ids,
            "llm_generated_interpretation": [],
            "human_reviewed_findings": [],
            "blocked_active_tools": blocked,
        },
        active_execution_blocked=True,
        dry_run_only=True,
    )
