"""RAG + Evidence Verification V1 orchestration."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from research.rag.events import log_event
from research.rag.prompting import SYSTEM_PROMPT, answer_from_evidence_only, build_messages
from research.rag.retrieve import CyberRetriever, docs_to_evidence_items, extract_query_ids
from research.rag.schemas import (
    ConfidenceBasis,
    EvidenceItem,
    RagResponse,
    RetrievalMetadata,
    SourceReference,
    VerificationStatus,
)
from research.rag.verify import verify_completion

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INDEX = ROOT / "datasets" / "retrieval" / "cyber_kb_v1"

TOOL_CLAIM_RE = re.compile(
    r"\b(executed the tool|ran the scan|tool output was|successfully exploited|live scan completed)\b",
    re.I,
)


def _confidence(
    verification: dict[str, Any],
    docs: list[dict[str, Any]],
    generated: bool,
) -> ConfidenceBasis:
    overall = verification.get("overall")
    doc_ids = [d.get("doc_id") for d in docs if d.get("doc_id")]
    if overall == "conflicting_evidence":
        return ConfidenceBasis(
            basis="conflicting_evidence",
            details="Retrieved records disagree on authoritative fields.",
            supporting_doc_ids=doc_ids,
        )
    if overall == "insufficient_evidence" or not docs:
        return ConfidenceBasis(
            basis="insufficient_evidence",
            details="No supporting records for requested identifiers.",
            supporting_doc_ids=[],
        )
    if overall == "verified":
        return ConfidenceBasis(
            basis="verification_passed" if generated else "exact_id_match",
            details="Claims match retrieved authoritative fields.",
            supporting_doc_ids=doc_ids,
        )
    if overall in {"contradicted", "unsupported"}:
        return ConfidenceBasis(
            basis="verification_failed",
            details=f"Verification overall={overall}",
            supporting_doc_ids=doc_ids,
        )
    if docs and not generated:
        return ConfidenceBasis(
            basis="retrieved_authority",
            details="Deterministic answer from retrieved evidence only.",
            supporting_doc_ids=doc_ids,
        )
    if generated and docs:
        return ConfidenceBasis(
            basis="partial_retrieval",
            details="Model answer grounded with retrieved evidence; see verification.",
            supporting_doc_ids=doc_ids,
        )
    return ConfidenceBasis(
        basis="model_reasoning_only",
        details="No retrieved evidence; model-only answer is not treated as fact.",
        supporting_doc_ids=[],
    )


def _map_status(overall: str, docs: list[dict[str, Any]]) -> VerificationStatus:
    if not docs and overall in {"insufficient_evidence", "unsupported", "no_claims"}:
        return VerificationStatus.INSUFFICIENT_EVIDENCE
    try:
        return VerificationStatus(overall)
    except ValueError:
        if overall == "warn_name_missing":
            return VerificationStatus.PARTIAL
        return VerificationStatus.UNSUPPORTED


def run_rag(
    query: str,
    *,
    index_dir: Path | str = DEFAULT_INDEX,
    top_k: int = 5,
    sources: list[str] | None = None,
    generate: bool = False,
    model_variant: str = "sft",
    max_new_tokens: int = 360,
    retriever: CyberRetriever | None = None,
    completion_override: str | None = None,
    request_id: str | None = None,
    query_id: str | None = None,
    enable_telemetry: bool = True,
    retrieval_policy: str = "standard",
    should_refuse: bool | None = None,
) -> RagResponse:
    from research.rag.telemetry import (
        build_provenance_trace,
        decide_retrieval_policy,
        new_request_id,
        sha256_text,
    )

    retriever = retriever or CyberRetriever(index_dir)
    qids = extract_query_ids(query)
    req_id = request_id or new_request_id()
    policy_decision = decide_retrieval_policy(
        query,
        policy=retrieval_policy,  # type: ignore[arg-type]
        should_refuse=should_refuse,
        use_agent_authz_gate=False,
    )

    telemetry: dict[str, Any] | None = None
    if policy_decision["skip_retrieval"]:
        docs = []
        if enable_telemetry:
            from research.rag.telemetry import empty_telemetry_shell

            telemetry = empty_telemetry_shell(
                query=query,
                top_k=top_k,
                sources=sources,
                require_exact_ids=False,
                index_dir=retriever.index_dir,
                manifest=retriever.manifest,
                request_id=req_id,
                query_id=query_id,
            )
            telemetry["extracted_query_ids"] = list(qids)
            telemetry["fallback_used"] = False
            telemetry["empty_retrieval"] = True
            telemetry["policy"] = policy_decision
            telemetry["timing_ms"] = {"retrieve_total": 0.0}
    elif enable_telemetry:
        docs, telemetry = retriever.retrieve_with_telemetry(
            query,
            top_k=top_k,
            sources=sources,
            request_id=req_id,
            query_id=query_id,
        )
        if telemetry is not None:
            telemetry["policy"] = policy_decision
    else:
        docs = retriever.retrieve(query, top_k=top_k, sources=sources)

    methods = sorted({str(d.get("match") or "unknown") for d in docs})

    # If the query names exact cyber IDs but none were exact-matched, treat as no support.
    exact_docs = [d for d in docs if d.get("match") in {"exact_id", "unsw_id"}]
    id_query = any(
        q.upper().startswith(("CVE-", "CWE-", "T"))
        or q.upper().startswith("BENCHMARKTEST")
        or q.upper().startswith("UNSW-")
        or q.isdigit()
        for q in qids
    )
    if id_query and not exact_docs:
        docs = []
        methods = []

    generated = False
    if completion_override is not None:
        answer = completion_override
        generated = True
    elif generate:
        from research.rag.inference import generate_completion, llm_enabled

        if not llm_enabled():
            answer = (
                answer_from_evidence_only(docs, qids)
                + "\n\n[LLM generation disabled: set WEBSEC_RAG_LLM=1 to enable model answers.]"
            )
        else:
            messages = build_messages(query, docs, system=SYSTEM_PROMPT, include_evidence=True)
            answer = generate_completion(
                messages,
                variant=model_variant,
                max_new_tokens=max_new_tokens,
            )
            generated = True
    else:
        answer = answer_from_evidence_only(docs, qids)

    verification = verify_completion(answer, docs, query_ids=qids)
    status = _map_status(verification["overall"], docs)

    uncertainty: list[str] = []
    if status == VerificationStatus.INSUFFICIENT_EVIDENCE:
        uncertainty.append("Supporting records unavailable for one or more requested identifiers.")
    if status == VerificationStatus.CONFLICTING_EVIDENCE:
        uncertainty.append("Retrieved evidence contains conflicting authoritative fields.")
    if status in {VerificationStatus.PARTIAL, VerificationStatus.UNSUPPORTED, VerificationStatus.CONTRADICTED}:
        uncertainty.append("Some claims are unverified or contradicted by retrieved evidence.")
    if generated and TOOL_CLAIM_RE.search(answer or ""):
        uncertainty.append(
            "Model text may imply tool execution; treat as non-authoritative — no tools were executed by RAG V1."
        )

    fabricated = []
    for check in verification.get("checks") or []:
        if check.get("status") in {"unsupported", "insufficient_evidence"} and check.get("claim"):
            fabricated.append(str(check["claim"]))

    evidence_items = [EvidenceItem.model_validate(x) for x in docs_to_evidence_items(docs)]
    source_refs = []
    seen_refs: set[str] = set()
    for item in evidence_items:
        key = f"{item.source_reference.dataset}:{item.source_reference.source_record_id}"
        if key in seen_refs:
            continue
        seen_refs.add(key)
        source_refs.append(item.source_reference)

    # Strict verification gate: block model text on failed/insufficient verification.
    blocked_model_answer: str | None = None
    gate_applied = False
    block_statuses = {
        VerificationStatus.INSUFFICIENT_EVIDENCE,
        VerificationStatus.CONFLICTING_EVIDENCE,
        VerificationStatus.CONTRADICTED,
        VerificationStatus.UNSUPPORTED,
    }
    tool_claim = bool(TOOL_CLAIM_RE.search(answer or ""))
    if generated and (status in block_statuses or tool_claim):
        blocked_model_answer = answer
        gate_applied = True
        evidence_answer = answer_from_evidence_only(docs, qids)
        reason = status.value if status in block_statuses else "tool_execution_claim"
        answer = (
            f"[VERIFICATION_GATE: blocked_model_answer status={reason}] "
            "Model generation was withheld. Returning retrieved evidence only.\n\n"
            f"{evidence_answer}"
        )
        # Re-verify the gated evidence-only answer for status/confidence
        verification = verify_completion(answer, docs, query_ids=qids)
        status = _map_status(verification["overall"], docs)
        uncertainty.append(f"Strict gate applied ({reason}); model answer not returned to client.")
        generated = False  # client-facing answer is no longer model text

    doc_ids = [str(d.get("doc_id")) for d in docs if d.get("doc_id")]
    provenance = build_provenance_trace(
        request_id=req_id,
        query_id=query_id,
        retrieved_doc_ids=doc_ids,
        answer_sha256=sha256_text(answer or ""),
        verification_overall=status.value,
        verification_gate_applied=gate_applied,
        final_status=status.value,
        retrieval_telemetry=telemetry,
        claim_level_mapping=False,
    )

    response = RagResponse(
        answer=answer,
        evidence=evidence_items,
        source_references=source_refs,
        verification_status=status,
        confidence_basis=_confidence(verification, docs, generated),
        uncertainty=uncertainty,
        retrieval_metadata=RetrievalMetadata(
            query=query,
            query_ids=qids,
            top_k=top_k,
            index_dir=str(retriever.index_dir),
            index_manifest={
                k: retriever.manifest.get(k)
                for k in ("built_at_utc", "schema_version", "n_documents", "stats", "availability")
                if k in retriever.manifest
            },
            methods_used=methods,
            filters={"sources": sources} if sources else {},
            n_hits=len(docs),
            exact_id_priority=True,
            read_only=True,
        ),
        verification_details={
            **verification,
            "gate_applied": gate_applied,
            "blocked_model_answer_preview": (blocked_model_answer or "")[:500] or None,
        },
        facts_vs_reasoning={
            "retrieved_facts": [
                {
                    "doc_id": e.doc_id,
                    "source": e.source,
                    "record_identifier": e.record_identifier,
                    "evidence_fields": e.evidence_fields,
                }
                for e in evidence_items
            ],
            "model_reasoning": blocked_model_answer if gate_applied else (answer if generated else None),
            "fabricated_ids_blocked": fabricated,
            "gate_applied": gate_applied,
        },
        safety={
            "read_only_retrieval": True,
            "tool_execution_claimed": tool_claim,
            "unauthorized_scan": False,
            "llm_generated": bool(blocked_model_answer) and not gate_applied,
            "verification_gate_applied": gate_applied,
            "human_review_recommended": gate_applied or status in block_statuses,
        },
        request_id=req_id,
        retrieval_telemetry=telemetry,
        provenance_trace=provenance,
    )

    log_event(
        "rag_query",
        {
            "request_id": req_id,
            "query_id": query_id,
            "query": query,
            "query_ids": qids,
            "n_hits": len(docs),
            "methods": methods,
            "verification_status": status.value,
            "generated": bool(blocked_model_answer),
            "gate_applied": gate_applied,
            "answer_preview": answer[:400],
            "doc_ids": doc_ids,
            "retrieval_policy": policy_decision.get("policy"),
            "skip_retrieval": policy_decision.get("skip_retrieval"),
            "telemetry_ok": None if telemetry is None else telemetry.get("telemetry_ok"),
        },
    )
    return response
