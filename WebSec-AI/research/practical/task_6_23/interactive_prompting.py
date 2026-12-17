"""Interactive-only chat prompts (Task 6.24).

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
    "Refuse unauthorized scanning, exploitation, credential attacks, or destructive actions."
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
) -> list[dict[str, str]]:
    """Build chat messages for interactive UI only."""
    from research.rag.prompting import format_evidence_block

    _, meta = resolve_profile(profile)
    system = INTERACTIVE_SYSTEM_PROMPT + " " + str(meta["brevity"])
    messages: list[dict[str, str]] = [{"role": "system", "content": system}]
    if history:
        for turn in history[-6:]:
            role = turn.get("role")
            content = (turn.get("content") or "")[:4000]
            if role in {"user", "assistant"} and content:
                messages.append({"role": role, "content": content})
    if enable_rag and docs:
        user_content = format_evidence_block(docs) + "\n\nUSER_QUERY:\n" + query
    else:
        user_content = query
    messages.append({"role": "user", "content": user_content})
    return messages
