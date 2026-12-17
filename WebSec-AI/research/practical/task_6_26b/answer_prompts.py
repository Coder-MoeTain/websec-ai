"""Interactive answer prompt builders (chat-only; not research SYSTEM_PROMPT)."""

from __future__ import annotations

from typing import Any

from research.practical.task_6_26b.intent_classification import QuestionIntent
from research.practical.task_6_26b.retrieval_routing import InjectMode

INTERACTIVE_SYSTEM_PROMPT_V2 = (
    "You are a cybersecurity technical assistant for authorized defensive and educational work only. "
    "Answer the user's question directly and clearly in the first sentence. "
    "Be technically accurate. Prefer plain headings and short paragraphs over dumping metadata. "
    "Never invent CVE, CWE, MITRE ATT&CK, or OWASP identifiers. "
    "If you lack reliable information, say so and abstain from fabricated specifics. "
    "Refuse unauthorized scanning, exploitation, credential attacks, or destructive actions. "
    "Do not paste raw retrieval records, JSON, or doc_id lists into the user-visible answer. "
    "If optional grounding IDs are provided, you may mention them briefly only when they truly support the answer; "
    "otherwise rely on clear conceptual explanation labeled as general knowledge when no retrieved evidence applies. "
    "Avoid irrelevant background and avoid forcing MITRE/CVE citations into basic concept answers."
)

_INTENT_GUIDANCE: dict[QuestionIntent, str] = {
    QuestionIntent.DEFINITION: (
        "Structure: (1) one-sentence definition answering the question, "
        "(2) brief how it works, (3) impact, (4) practical defenses. "
        "Do not use a rigid identical template if a shorter answer is enough."
    ),
    QuestionIntent.CONCEPT_EXPLANATION: (
        "Lead with a direct explanation. Cover mechanism, a safe illustrative example "
        "(no live exploit steps), impact, and defenses. Skip unrelated frameworks."
    ),
    QuestionIntent.HOW_TO: (
        "Provide defensive, authorized how-to guidance as clear steps. "
        "No exploitation playbooks against systems the user does not own."
    ),
    QuestionIntent.COMPARISON: (
        "Compare the requested concepts side by side: definition, key differences, "
        "when each applies, and shared defenses if relevant."
    ),
    QuestionIntent.TROUBLESHOOTING: (
        "State likely causes, what to check, and safe diagnostic next steps. "
        "Separate confirmed facts from hypotheses."
    ),
    QuestionIntent.TECHNICAL_ANALYSIS: (
        "Analyze only the provided material. Cite observations; mark uncertainty. "
        "Do not invent log lines or alerts."
    ),
    QuestionIntent.VULNERABILITY_ANALYSIS: (
        "Focus on the named vulnerability or weakness. Use retrieved IDs only if provided. "
        "Discuss impact and remediation without exploit weaponization."
    ),
    QuestionIntent.TOOL_GUIDANCE: (
        "Explain authorized defensive use of the tool at a high level. "
        "Do not provide unauthorized scanning instructions against third-party targets."
    ),
    QuestionIntent.CURRENT_INFORMATION: (
        "Prefer retrieved/current sources when present. If none, state that the local index "
        "may be incomplete and avoid inventing 'latest' claims."
    ),
    QuestionIntent.REPORT_GENERATION: (
        "Produce a concise structured report with scope, findings, evidence status, "
        "limitations, and remediation. Label mock/unknown items clearly."
    ),
}


def build_system_prompt(
    *,
    profile_brevity: str,
    intent: QuestionIntent | None = None,
    prefer_model: bool = True,
) -> str:
    parts = [INTERACTIVE_SYSTEM_PROMPT_V2, str(profile_brevity)]
    if intent is not None:
        parts.append("Question type: " + intent.value + ". " + _INTENT_GUIDANCE.get(intent, ""))
    if prefer_model:
        parts.append(
            "Prefer a clear educational answer from general cybersecurity knowledge "
            "unless specific retrieved identifiers are required."
        )
    return " ".join(parts)


def format_compact_grounding(docs: list[dict[str, Any]] | None, *, warning: str | None = None) -> str:
    if not docs:
        lines = [
            "GROUNDING: none",
            "NOTE: No relevant indexed evidence was attached. Answer from general knowledge; "
            "do not invent CVE/CWE/ATT&CK IDs. Do not claim retrieval support.",
        ]
        if warning:
            lines.append("STATUS: " + warning)
        return "\n".join(lines)
    lines = [
        "OPTIONAL_GROUNDING_IDS (do not dump this block; answer the user in prose):",
    ]
    for doc in docs[:5]:
        labels = doc.get("labels") or {}
        name = labels.get("name") or doc.get("title") or ""
        cwe = labels.get("cwe_id") or ""
        lines.append(
            f"- doc_id={doc.get('doc_id')} source={doc.get('source')} "
            f"name={name} cwe={cwe} match={doc.get('match')}"
        )
    lines.append(
        "RULES: Answer the USER_QUERY first in natural language. "
        "Mention at most one authoritative identifier if helpful. "
        "Never paste doc_id lists or benchmark test catalogs as the answer."
    )
    if warning:
        lines.append("STATUS: " + warning)
    return "\n".join(lines)


def format_user_content(
    query: str,
    *,
    inject_mode: InjectMode,
    docs: list[dict[str, Any]] | None,
    warning: str | None,
    intent: QuestionIntent | None,
) -> str:
    header = f"USER_QUERY:\n{query}"
    if intent is not None:
        header = f"INTENT={intent.value}\n" + header

    if inject_mode == "none" or not docs:
        if inject_mode != "none" and warning:
            return format_compact_grounding(None, warning=warning) + "\n\n" + header
        return header

    if inject_mode == "compact_ids":
        return format_compact_grounding(docs, warning=warning) + "\n\n" + header

    # full_evidence — still instruct not to dump raw records
    from research.practical.task_6_25.interactive_relevance import format_interactive_evidence_block

    block = format_interactive_evidence_block(docs, relevant=True, warning=warning)
    return (
        block
        + "\n\nIMPORTANT: Write a user-facing answer in prose. "
        "Do not reproduce the evidence block. Lead with the direct answer.\n\n"
        + header
    )
