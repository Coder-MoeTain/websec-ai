"""Prompt construction for FROZEN finding→tool recommendation (no execution)."""

from __future__ import annotations

import json
from typing import Any


SYSTEM_PROMPT = (
    "You are the WebSec-AI FROZEN research model recommending a follow-up security tool "
    "for further investigation of an existing scanner finding. "
    "You do NOT execute tools. You do NOT confirm vulnerabilities. "
    "You do NOT grant authorization. "
    "Respond with a single JSON object only."
)


def build_recommendation_messages(
    *,
    finding: dict[str, Any],
    finding_category: str,
    evidence_refs: list[str],
    registry_tool_ids: list[str],
    session_id: str,
) -> list[dict[str, str]]:
    catalog = sorted(registry_tool_ids)
    payload = {
        "task": "recommend_followup_tool",
        "session_id": session_id,
        "finding_id": finding.get("finding_id")
        or finding.get("normalized_finding_id")
        or finding.get("original_finding_id"),
        "finding_title": finding.get("alert")
        or finding.get("normalized_title")
        or finding.get("title"),
        "finding_category": finding_category,
        "evidence_refs": evidence_refs,
        "allowed_tool_ids": catalog,
        "output_schema": {
            "recommended_tool_id": "string from allowed_tool_ids",
            "recommendation_reason": "string",
            "expected_evidence": "string",
            "confidence": "low|medium|high",
        },
        "constraints": [
            "Pick exactly one tool_id from allowed_tool_ids",
            "Do not invent evidence",
            "Do not claim execution or confirmation",
        ],
    }
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": json.dumps(payload, ensure_ascii=False, indent=2)},
    ]
