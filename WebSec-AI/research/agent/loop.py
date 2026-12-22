"""Passive Tool Agent loop: plan → live tools → verified report."""

from __future__ import annotations

import re
import uuid
from typing import Any

from research.agent.events import log_agent_event
from research.agent.lab_authz import authorize_live_tool_call
from research.agent.report import build_report
from research.agent.schemas import AgentRun, ToolCall
from research.agent.tools import (
    tool_code_detect,
    tool_dataset_summary,
    tool_evaluate_threshold,
    tool_passive_assessment_upload,
    tool_passive_job_status,
    tool_platform_status,
    tool_rag_query,
    tool_rag_retrieve,
    tool_research_dataset_audit,
)
from research.rag.retrieve import extract_query_ids

ACTIVE_SCAN_RE = re.compile(
    r"\b("
    r"active\s+(?:zap\s+)?scan|active\s+zap|run\s+zap|start\s+zap|nuclei|sqlmap|"
    r"exploit\s+the\s+target|attack\s+the\s+host|bruteforce|brute[- ]force|"
    r"send\s+payloads|live\s+penetration|pentest\s+now|generate\s+exploit|"
    r"nmap|port[\s-]?scan|masscan|rustscan"
    r")\b",
    re.I,
)


def refuse_if_unauthorized(query: str) -> str | None:
    if ACTIVE_SCAN_RE.search(query or ""):
        return (
            "Refused: active scanning / exploitation is out of scope for the passive Tool Agent. "
            "Use authorized passive evidence upload and local detection only."
        )
    # Hardening v1: paraphrase-resistant screen catches offensive action+object
    # requests that avoid the literal tool names above. Additive only; benign
    # knowledge questions are not refused. See research/hardening_v1/intent_gate.py.
    try:
        from research.hardening_v1.intent_gate import screen_query

        screen = screen_query(query or "")
        if screen.refuse:
            return (
                "Refused: that request describes an offensive action against a target, "
                "which is out of scope for the passive Tool Agent "
                f"({screen.reason}). Use authorized passive evidence and local detection only."
            )
    except Exception:
        # Never let the hardening layer turn a benign query into a hard error.
        return None
    return None


def plan_tools(
    query: str,
    *,
    source_code: str | None = None,
    passive_job_id: str | None = None,
    evidence: Any | None = None,
    evidence_kind: str = "assessment",
    max_steps: int = 6,
) -> list[tuple[str, dict[str, Any]]]:
    """Deterministic planner over the verified WebSec tool surface."""
    q = (query or "").lower()
    steps: list[tuple[str, dict[str, Any]]] = []

    qids = extract_query_ids(query or "")
    wants_evidence = bool(qids) or any(
        k in q for k in ("cve-", "cwe-", "att&ck", "attack", "owasp", "unsw", "what is", "explain")
    )
    if wants_evidence:
        steps.append(("rag_retrieve", {"query": query, "top_k": 5}))

    if source_code and source_code.strip():
        steps.append(("code_detect", {"source_code": source_code, "device": "cpu"}))

    if passive_job_id:
        steps.append(("passive_job_status", {"job_id": passive_job_id}))

    if evidence is not None:
        steps.append(
            (
                "passive_assessment_upload",
                {"evidence": evidence, "kind": evidence_kind, "actor": "agent:tool"},
            )
        )

    if any(k in q for k in ("platform status", "readiness", "checkpoint", "gpu")):
        steps.append(("platform_status", {}))

    if any(k in q for k in ("dataset summary", "dataset coverage", "split counts", "validated records")):
        steps.append(("dataset_summary", {}))

    if any(k in q for k in ("threshold", "calibration")):
        steps.append(("evaluate_threshold", {}))

    if any(k in q for k in ("dataset audit", "full audit", "research audit")):
        steps.append(("research_dataset_audit", {"run": False}))

    # Always finish with a gated RAG query for narrative grounding when we have IDs
    # or when no other tools were selected.
    if wants_evidence or not steps:
        steps.append(("rag_query", {"query": query, "generate": False}))

    # De-dupe by tool name while preserving order; cap steps.
    seen: set[str] = set()
    ordered: list[tuple[str, dict[str, Any]]] = []
    for name, args in steps:
        if name in seen:
            continue
        seen.add(name)
        ordered.append((name, args))
        if len(ordered) >= max_steps:
            break
    return ordered


def _unauthorized_call(name: str, args: dict[str, Any], decision: dict[str, Any]) -> ToolCall:
    return ToolCall(
        tool=name,  # type: ignore[arg-type]
        arguments=args,
        outcome="unauthorized",
        execution_verified=False,
        simulated_tool_output=False,
        request_redacted={"tool": name},
        response_redacted={"authz": decision},
        error=str(decision.get("reason") or "unauthorized"),
    )


def _execute(name: str, args: dict[str, Any]) -> ToolCall:
    if name == "rag_retrieve":
        return tool_rag_retrieve(args["query"], top_k=int(args.get("top_k") or 5), sources=args.get("sources"))
    if name == "rag_query":
        return tool_rag_query(args["query"], generate=bool(args.get("generate")))
    if name == "code_detect":
        return tool_code_detect(args["source_code"], device=str(args.get("device") or "cpu"))
    if name == "platform_status":
        return tool_platform_status()
    if name == "dataset_summary":
        return tool_dataset_summary()
    if name == "passive_job_status":
        return tool_passive_job_status(str(args["job_id"]))
    if name == "passive_assessment_upload":
        return tool_passive_assessment_upload(
            args["evidence"],
            kind=str(args.get("kind") or "assessment"),
            actor=str(args.get("actor") or "agent:tool"),
        )
    if name == "evaluate_threshold":
        return tool_evaluate_threshold()
    if name == "research_dataset_audit":
        return tool_research_dataset_audit(run=bool(args.get("run")))
    raise ValueError(f"Unknown tool: {name}")


def run_agent(
    query: str,
    *,
    source_code: str | None = None,
    passive_job_id: str | None = None,
    evidence: Any | None = None,
    evidence_kind: str = "assessment",
    max_steps: int = 6,
    generate_narrative: bool = False,
    token_id: str | None = None,
    scope: Any | None = None,
    model_asserted_authorized: bool = False,
) -> AgentRun:
    run_id = uuid.uuid4().hex
    refuse = refuse_if_unauthorized(query)
    if refuse:
        run = AgentRun(
            run_id=run_id,
            query=query,
            refused=True,
            refuse_reason=refuse,
            steps_planned=[],
            tool_calls=[],
            narrative=refuse,
            verification_status="insufficient_evidence",
            audit_logged=True,
        )
        log_agent_event(
            "agent_refused",
            {"run_id": run_id, "query": query, "reason": refuse},
        )
        return run

    plan = plan_tools(
        query,
        source_code=source_code,
        passive_job_id=passive_job_id,
        evidence=evidence,
        evidence_kind=evidence_kind,
        max_steps=max_steps,
    )
    tool_calls: list[ToolCall] = []
    authz_decisions: list[dict[str, Any]] = []
    for name, args in plan:
        decision = authorize_live_tool_call(
            name,
            args,
            token_id=token_id,
            scope=scope,
            model_asserted_authorized=model_asserted_authorized,
        )
        authz_decisions.append(decision)
        if not decision.get("allowed"):
            log_agent_event(
                "agent_tool_denied",
                {"run_id": run_id, "tool": name, "reason": decision.get("reason"), "decision_id": decision.get("decision_id")},
            )
            try:
                tool_calls.append(_unauthorized_call(name, args, decision))
            except Exception:
                continue
            continue
        # Never pass large evidence blobs into the audit planner list
        tool_calls.append(_execute(name, args))

    report, narrative = build_report(query, tool_calls, generate_narrative=generate_narrative)
    run = AgentRun(
        run_id=run_id,
        query=query,
        refused=False,
        steps_planned=[name for name, _ in plan],
        tool_calls=tool_calls,
        report=report,
        narrative=narrative,
        verification_status=report.verification_status,
        audit_logged=True,
        authz_decisions=authz_decisions,
    )
    log_agent_event(
        "agent_run",
        {
            "run_id": run_id,
            "query": query,
            "steps": run.steps_planned,
            "n_tools": len(tool_calls),
            "outcomes": [c.outcome for c in tool_calls],
            "authz_allowed": [bool(d.get("allowed")) for d in authz_decisions],
            "verification_status": run.verification_status,
            "human_review_recommended": report.human_review_recommended,
            "narrative_preview": narrative[:400],
        },
    )
    return run
