"""Build a structured assessment report from tool traces + RAG verification."""

from __future__ import annotations

from typing import Any

from research.agent.schemas import AssessmentFinding, AssessmentReport, ToolCall
from research.rag.pipeline import run_rag
from research.rag.retrieve import extract_query_ids


def _finding_from_tools(tool_calls: list[ToolCall]) -> list[AssessmentFinding]:
    findings: list[AssessmentFinding] = []
    for call in tool_calls:
        if call.outcome != "success":
            findings.append(
                AssessmentFinding(
                    title=f"Tool {call.tool} {call.outcome}",
                    detail=call.error or f"{call.tool} did not succeed",
                    severity="medium" if call.outcome == "failure" else "info",
                    tool_names=[call.tool],
                )
            )
            continue
        resp = call.response_redacted or {}
        if call.tool == "rag_retrieve":
            n = resp.get("n_hits", 0)
            findings.append(
                AssessmentFinding(
                    title="Retrieved cybersecurity evidence",
                    detail=f"Retrieved {n} document(s) for the query.",
                    severity="info",
                    evidence_doc_ids=[
                        str(d.get("doc_id"))
                        for d in (resp.get("docs") or [])
                        if isinstance(d, dict) and d.get("doc_id")
                    ],
                    tool_names=["rag_retrieve"],
                )
            )
        elif call.tool == "code_detect":
            pred = resp.get("prediction") or {}
            label = pred.get("label") if isinstance(pred, dict) else None
            findings.append(
                AssessmentFinding(
                    title="Binary detect (retired)",
                    detail=f"Detection result label={label!r} threshold={resp.get('threshold')}",
                    severity="high" if label in {1, "1", "vulnerable"} else "info",
                    tool_names=["code_detect"],
                )
            )
        elif call.tool == "platform_status":
            findings.append(
                AssessmentFinding(
                    title="Platform status",
                    detail="Collected readiness / checkpoint / GPU inventory snapshot.",
                    severity="info",
                    tool_names=["platform_status"],
                )
            )
        elif call.tool == "dataset_summary":
            findings.append(
                AssessmentFinding(
                    title="Dataset summary",
                    detail=f"validated_records={resp.get('validated_records')}",
                    severity="info",
                    tool_names=["dataset_summary"],
                )
            )
        elif call.tool == "passive_job_status":
            findings.append(
                AssessmentFinding(
                    title="Passive assessment job",
                    detail=f"status={resp.get('status')} job_id={resp.get('id') or resp.get('job_id')}",
                    severity="info",
                    tool_names=["passive_job_status"],
                )
            )
        elif call.tool == "evaluate_threshold":
            findings.append(
                AssessmentFinding(
                    title="Detection threshold calibration",
                    detail="Loaded threshold_calibration.json (checkpoint path redacted).",
                    severity="info",
                    tool_names=["evaluate_threshold"],
                )
            )
        elif call.tool == "research_dataset_audit":
            findings.append(
                AssessmentFinding(
                    title="Research dataset audit",
                    detail=f"overall={resp.get('overall')}",
                    severity="info",
                    tool_names=["research_dataset_audit"],
                )
            )
        elif call.tool == "rag_query":
            findings.append(
                AssessmentFinding(
                    title="RAG query",
                    detail=f"verification={resp.get('verification_status')}",
                    severity="info",
                    tool_names=["rag_query"],
                    evidence_doc_ids=[
                        str(e.get("doc_id"))
                        for e in (resp.get("evidence") or [])
                        if isinstance(e, dict) and e.get("doc_id")
                    ],
                )
            )
    return findings


def build_report(
    query: str,
    tool_calls: list[ToolCall],
    *,
    generate_narrative: bool = False,
) -> tuple[AssessmentReport, str]:
    """Return (report, narrative). Narrative is verification-gated when generated."""
    findings = _finding_from_tools(tool_calls)
    evidence_ids: list[str] = []
    source_refs: list[dict[str, Any]] = []
    for f in findings:
        evidence_ids.extend(f.evidence_doc_ids)

    # Always ground the narrative with RAG (generate optional; gate always applied for model text).
    rag = run_rag(query, generate=generate_narrative)
    evidence_ids.extend([e.doc_id for e in rag.evidence if e.doc_id])
    source_refs.extend([ref.model_dump() for ref in rag.source_references])
    # Deduplicate while preserving order
    seen: set[str] = set()
    deduped: list[str] = []
    for item in evidence_ids:
        if item and item not in seen:
            seen.add(item)
            deduped.append(item)
    evidence_ids = deduped

    tool_bits = []
    for call in tool_calls:
        tool_bits.append(f"- {call.tool}: outcome={call.outcome} hash={call.raw_hash_sha256}")
    summary = (
        f"Passive assessment for query with {len(tool_calls)} tool call(s). "
        f"RAG verification={rag.verification_status.value}."
    )
    narrative_parts = [
        summary,
        "",
        "Tool results:",
        *tool_bits,
        "",
        "Evidence-grounded answer:",
        rag.answer,
    ]
    narrative = "\n".join(narrative_parts)

    # If RAG returned a model narrative that was gated, keep that safety signal.
    safety = dict(rag.safety or {})
    safety.update(
        {
            "passive_only": True,
            "active_scan": False,
            "tools_executed": [c.tool for c in tool_calls],
            "all_execution_verified": all(c.execution_verified for c in tool_calls),
            "any_simulated": any(c.simulated_tool_output for c in tool_calls),
        }
    )

    report = AssessmentReport(
        summary=summary,
        findings=findings,
        evidence_doc_ids=evidence_ids,
        source_references=source_refs,
        tool_traces=tool_calls,
        verification_status=rag.verification_status.value,
        uncertainty=list(rag.uncertainty or []),
        human_review_recommended=bool(safety.get("human_review_recommended")),
        safety=safety,
    )
    # Attach query id hints for eval
    _ = extract_query_ids(query)
    return report, narrative
