"""Interactive-only chat prompts (Tasks 6.24 / 6.25 / 6.26B).

Does NOT modify research/evaluation `research.rag.prompting.SYSTEM_PROMPT`.
"""

from __future__ import annotations

from typing import Any

from research.practical.task_6_26b.answer_prompts import (
    INTERACTIVE_SYSTEM_PROMPT_V2,
    build_system_prompt,
    format_user_content,
)
from research.practical.task_6_26b.intent_classification import QuestionIntent
from research.practical.task_6_26b.retrieval_routing import InjectMode

# Back-compat alias used by status/docs
INTERACTIVE_SYSTEM_PROMPT = INTERACTIVE_SYSTEM_PROMPT_V2

INTERACTIVE_PROFILES: dict[str, dict[str, Any]] = {
    "quick": {
        "max_new_tokens": 192,
        "label": "Quick",
        "brevity": "Answer briefly in a few short paragraphs or bullets, and finish every sentence.",
    },
    "standard": {
        "max_new_tokens": 320,
        "label": "Standard",
        "brevity": "Keep the answer focused; prefer clarity over length, and finish every sentence.",
    },
    "detailed": {
        "max_new_tokens": 640,
        "label": "Detailed",
        "brevity": "Provide a clear, moderately detailed defensive explanation with root cause, impact, and remediations.",
    },
    "research": {
        "max_new_tokens": 768,
        "label": "Research",
        "brevity": "Provide a thorough research-style answer covering mechanism, impact, evidence limits, and defenses.",
    },
}

DEFAULT_INTERACTIVE_PROFILE = "detailed"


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
    _, meta = resolve_profile(profile)
    rag_meta = rag_meta or {}

    intent_raw = (rag_meta.get("intent") or {}).get("primary")
    intent: QuestionIntent | None = None
    if intent_raw:
        try:
            intent = QuestionIntent(str(intent_raw))
        except ValueError:
            intent = None

    inject_mode: InjectMode = rag_meta.get("inject_mode") or ("compact_ids" if enable_rag else "none")
    if inject_mode not in {"none", "compact_ids", "full_evidence"}:
        inject_mode = "none"

    prefer_model = bool(rag_meta.get("prefer_model_knowledge", not enable_rag))
    system = build_system_prompt(
        profile_brevity=str(meta["brevity"]),
        intent=intent,
        prefer_model=prefer_model,
    )

    messages: list[dict[str, str]] = [{"role": "system", "content": system}]
    if history:
        for turn in history[-6:]:
            role = turn.get("role")
            content = (turn.get("content") or "")[:4000]
            if role in {"user", "assistant"} and content:
                messages.append({"role": role, "content": content})

    relevant = bool(docs) and bool(rag_meta.get("relevant_evidence_found", True))
    use_docs = docs if (enable_rag and relevant and inject_mode != "none") else None
    user_content = format_user_content(
        query,
        inject_mode=inject_mode if use_docs is not None else "none",
        docs=use_docs,
        warning=rag_meta.get("warning"),
        intent=intent,
    )
    messages.append({"role": "user", "content": user_content})
    return messages
