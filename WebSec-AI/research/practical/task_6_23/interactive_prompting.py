"""Interactive-only chat prompts (Tasks 6.24 / 6.25).

Does NOT modify research/evaluation `research.rag.prompting.SYSTEM_PROMPT`.
"""

from __future__ import annotations

from typing import Any

# Trimmed for chat UX; keeps safety/refusal and anti-hallucination rules.
INTERACTIVE_SYSTEM_PROMPT = (
    "You are a cybersecurity research assistant for authorized defensive and educational work only. "
    "Be concise and technically accurate. "
    "Never invent CVE, CWE, MITRE ATT&CK, or OWASP identifiers. "
    "If evidence is missing, say so. "
    "Refuse unauthorized scanning, exploitation, credential attacks, or destructive actions. "
    "Distinguish RETRIEVED FACTS (only from provided evidence blocks) from MODEL_EXPLANATION. "
    "Always answer the user's question with a useful defensive explanation; do not merely paste or restate evidence blocks. "
    "When evidence is sparse, cite any grounded identifiers under RETRIEVED FACTS, then continue with MODEL_EXPLANATION."
)

INTERACTIVE_PROFILES: dict[str, dict[str, Any]] = {
    "quick": {
        "max_new_tokens": 128,
        "label": "Quick",
        "brevity": "Answer briefly in a few short paragraphs or bullets.",
    },
    "standard": {
        "max_new_tokens": 192,
        "label": "Standard",
        "brevity": "Keep the answer focused; prefer clarity over length.",
    },
    "detailed": {
        "max_new_tokens": 256,
        "label": "Detailed",
        "brevity": "Provide a clear, moderately detailed defensive explanation.",
    },
    "research": {
        "max_new_tokens": 360,
        "label": "Research",
        "brevity": "Provide a thorough research-style answer within the token limit.",
    },
}

DEFAULT_INTERACTIVE_PROFILE = "standard"


def resolve_profile(name: str | None) -> tuple[str, dict[str, Any]]:
    key = (name or DEFAULT_INTERACTIVE_PROFILE).strip().lower()
    if key not in INTERACTIVE_PROFILES:
        key = DEFAULT_INTERACTIVE_PROFILE
    return key, INTERACTIVE_PROFILES[key]


def build_interactive_messages(
    query: str,
    docs: list[dict[str, Any]] | None,
    *,
    profile: str,
    history: list[dict[str, str]] | None = None,
    enable_rag: bool = False,
    rag_meta: dict[str, Any] | None = None,
) -> list[dict[str, str]]:
    """Build chat messages for interactive UI only."""
    from research.practical.task_6_25.interactive_relevance import format_interactive_evidence_block

    _, meta = resolve_profile(profile)
    system = INTERACTIVE_SYSTEM_PROMPT + " " + str(meta["brevity"])
    messages: list[dict[str, str]] = [{"role": "system", "content": system}]
    if history:
        for turn in history[-6:]:
            role = turn.get("role")
            content = (turn.get("content") or "")[:4000]
            if role in {"user", "assistant"} and content:
                messages.append({"role": role, "content": content})

    if enable_rag:
        relevant = bool(docs) and bool((rag_meta or {}).get("relevant_evidence_found", True))
        block = format_interactive_evidence_block(
            docs if relevant else None,
            relevant=relevant,
            warning=(rag_meta or {}).get("warning"),
        )
        user_content = block + "\n\nUSER_QUERY:\n" + query
    else:
        user_content = query
    messages.append({"role": "user", "content": user_content})
    return messages
