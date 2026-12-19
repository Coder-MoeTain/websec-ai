"""Interactive RAG routing — when to retrieve and how to inject evidence."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from research.practical.task_6_26b.intent_classification import (
    IntentResult,
    QuestionIntent,
    classify_question_intent,
)

InjectMode = Literal["none", "compact_ids", "full_evidence"]


@dataclass
class RetrievalRoute:
    use_retrieval: bool
    inject_mode: InjectMode
    reason: str
    intent: IntentResult
    prefer_model_knowledge: bool
    require_exact_ids: bool


_KNOWN_CONCEPT_TOPICS = {
    "sql_injection",
    "process_injection",
    "xss",
    "csrf",
    "command_injection",
    "authentication",
    "authorization",
    "network",
    "host",
    "cloud",
    "cryptography",
    "vuln_mgmt",
    "threat_intel",
    "defensive",
}


def decide_retrieval_route(query: str, *, enable_rag: bool) -> RetrievalRoute:
    """Decide retrieval/injection for interactive chat only.

    Does not change research/evaluation retrieval. When enable_rag is False,
    never retrieves. When True, may still prefer model knowledge for basic
    definitions while optionally keeping compact ID grounding.
    """
    intent = classify_question_intent(query)
    has_ids = bool(intent.query_ids)
    known_concept = bool(set(intent.topic_hints) & _KNOWN_CONCEPT_TOPICS)

    if not enable_rag:
        return RetrievalRoute(
            use_retrieval=False,
            inject_mode="none",
            reason="rag_disabled_by_user",
            intent=intent,
            prefer_model_knowledge=True,
            require_exact_ids=False,
        )

    # Exact CVE/CWE/technique IDs → retrieve and ground
    if has_ids and any(x.upper().startswith(("CVE-", "CWE-", "T")) for x in intent.query_ids):
        return RetrievalRoute(
            use_retrieval=True,
            inject_mode="full_evidence",
            reason="exact_identifier_lookup",
            intent=intent,
            prefer_model_knowledge=False,
            require_exact_ids=True,
        )

    if intent.primary == QuestionIntent.CURRENT_INFORMATION:
        return RetrievalRoute(
            use_retrieval=True,
            inject_mode="compact_ids",
            reason="current_information_needs_sources",
            intent=intent,
            prefer_model_knowledge=False,
            require_exact_ids=False,
        )

    if intent.primary in {QuestionIntent.TECHNICAL_ANALYSIS, QuestionIntent.REPORT_GENERATION}:
        return RetrievalRoute(
            use_retrieval=True,
            inject_mode="full_evidence" if intent.primary == QuestionIntent.TECHNICAL_ANALYSIS else "compact_ids",
            reason="analysis_or_report_benefits_from_evidence",
            intent=intent,
            prefer_model_knowledge=False,
            require_exact_ids=False,
        )

    if intent.primary == QuestionIntent.VULNERABILITY_ANALYSIS and has_ids:
        return RetrievalRoute(
            use_retrieval=True,
            inject_mode="full_evidence",
            reason="vulnerability_id_analysis",
            intent=intent,
            prefer_model_knowledge=False,
            require_exact_ids=True,
        )

    # Basic definitions / concept explanations for known topics → model-first
    if intent.primary in {QuestionIntent.DEFINITION, QuestionIntent.CONCEPT_EXPLANATION} and known_concept:
        return RetrievalRoute(
            use_retrieval=False,
            inject_mode="none",
            reason="known_concept_prefer_direct_model_answer",
            intent=intent,
            prefer_model_knowledge=True,
            require_exact_ids=False,
        )

    if intent.primary in {QuestionIntent.COMPARISON, QuestionIntent.HOW_TO, QuestionIntent.TOOL_GUIDANCE} and known_concept:
        return RetrievalRoute(
            use_retrieval=False,
            inject_mode="none",
            reason="structured_educational_answer_without_kb_dump",
            intent=intent,
            prefer_model_knowledge=True,
            require_exact_ids=False,
        )

    if intent.primary == QuestionIntent.TROUBLESHOOTING:
        return RetrievalRoute(
            use_retrieval=True,
            inject_mode="compact_ids",
            reason="troubleshooting_optional_enrichment",
            intent=intent,
            prefer_model_knowledge=True,
            require_exact_ids=False,
        )

    # Default when RAG enabled but no strong signal: compact if we retrieve
    return RetrievalRoute(
        use_retrieval=True,
        inject_mode="compact_ids",
        reason="rag_enabled_default_compact",
        intent=intent,
        prefer_model_knowledge=True,
        require_exact_ids=False,
    )


def route_to_dict(route: RetrievalRoute) -> dict[str, Any]:
    from research.practical.task_6_26b.intent_classification import intent_to_dict

    return {
        "use_retrieval": route.use_retrieval,
        "inject_mode": route.inject_mode,
        "reason": route.reason,
        "prefer_model_knowledge": route.prefer_model_knowledge,
        "require_exact_ids": route.require_exact_ids,
        "intent": intent_to_dict(route.intent),
    }
