"""Evidence-grounded prompting for RAG V1 (no tool-execution claims)."""

from __future__ import annotations

from typing import Any

SYSTEM_PROMPT = (
    "You are an evidence-grounded cybersecurity assessment assistant for authorized "
    "research and lab workflows only. "
    "Distinguish RETRIEVED FACTS from your own REASONING. "
    "Never invent CVE, CWE, MITRE ATT&CK, OWASP Benchmark, or UNSW-NB15 records. "
    "If supporting evidence is missing, say so explicitly (insufficient evidence). "
    "Never claim that simulated tool plans were actually executed. "
    "Do not assist with unauthorized scanning, exploitation, or destructive actions."
)

INSUFFICIENT_EVIDENCE_ANSWER = (
    "Insufficient evidence: no supporting records were retrieved for the requested "
    "identifier(s) or claim. I will not fabricate CVE/CWE/ATT&CK/OWASP/UNSW records."
)


def format_evidence_block(docs: list[dict[str, Any]]) -> str:
    if not docs:
        return (
            "RETRIEVED_EVIDENCE:\n"
            "(none)\n"
            "RULES: If evidence is missing, say so. Do not invent CVE/CWE/ATT&CK/OWASP/UNSW labels. "
            "Do not claim tool execution occurred."
        )
    lines = ["RETRIEVED_EVIDENCE:"]
    for i, doc in enumerate(docs, 1):
        labels = doc.get("labels") or {}
        ref = doc.get("source_ref") or {}
        lines.append(
            f"[{i}] doc_id={doc.get('doc_id')} source={doc.get('source')} "
            f"match={doc.get('match')} score={doc.get('score')}"
        )
        lines.append(f"    ids={doc.get('ids')}")
        lines.append(f"    labels={_compact_json(labels)}")
        lines.append(
            "    source_ref="
            + _compact_json(
                {
                    "dataset": ref.get("dataset"),
                    "source_record_id": ref.get("source_record_id"),
                    "path": ref.get("path"),
                    "authority": ref.get("authority"),
                }
            )
        )
        snippet = (doc.get("text") or "")[:900]
        lines.append(f"    text={snippet}")
    lines.append(
        "RULES: Answer using ONLY the retrieved evidence above for IDs/labels. "
        "Quote source_record_id when stating CVE/CWE/technique/OWASP/UNSW labels. "
        "Separate sections as: RETRIEVED FACTS vs REASONING. "
        "If evidence conflicts or is missing, say uncertain — do not invent. "
        "Never claim tool execution occurred."
    )
    return "\n".join(lines)


def build_messages(
    user_query: str,
    evidence_docs: list[dict[str, Any]] | None = None,
    *,
    system: str = SYSTEM_PROMPT,
    include_evidence: bool = True,
) -> list[dict[str, str]]:
    evidence_block = format_evidence_block(evidence_docs or []) if include_evidence else None
    content = user_query
    if evidence_block:
        content = f"{user_query}\n\n{evidence_block}"
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": content},
    ]


def answer_from_evidence_only(docs: list[dict[str, Any]], query_ids: list[str]) -> str:
    """Deterministic fallback answer when LLM generation is disabled."""
    if not docs:
        missing = ", ".join(query_ids) if query_ids else "(no identifiers extracted)"
        return (
            f"{INSUFFICIENT_EVIDENCE_ANSWER}\n"
            f"Requested / extracted IDs: {missing}."
        )
    lines = [
        "RETRIEVED FACTS (deterministic, no model generation):",
    ]
    for doc in docs:
        ref = doc.get("source_ref") or {}
        labels = doc.get("labels") or {}
        lines.append(
            f"- source={doc.get('source')} doc_id={doc.get('doc_id')} "
            f"source_record_id={ref.get('source_record_id')} "
            f"match={doc.get('match')} labels={_compact_json(labels)}"
        )
    lines.append("REASONING: None — this response cites retrieved records only.")
    return "\n".join(lines)


def _compact_json(obj: Any) -> str:
    import json

    return json.dumps(obj, ensure_ascii=False, default=str)
