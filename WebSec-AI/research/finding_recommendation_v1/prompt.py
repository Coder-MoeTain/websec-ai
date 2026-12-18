"""Prompt construction for FROZEN finding→tool recommendation (no execution).

Phase 8.9F: richer canonical catalog + explicit non-canonical rejection guidance.
Tuned from development observations only — held-out cases not used for prompt design.
"""

from __future__ import annotations

import json
from typing import Any

from research.finding_recommendation_v1.registry_alignment import (
    CATEGORY_ACCEPTABLE_TOOLS,
    CATEGORY_PREFERRED_TOOL,
    NON_CANONICAL_MODEL_STRINGS_OBSERVED,
    canonical_tool_catalog,
)

SYSTEM_PROMPT = (
    "You are the WebSec-AI FROZEN research model recommending a follow-up security tool "
    "for further investigation of an existing scanner finding. "
    "You do NOT execute tools. You do NOT confirm vulnerabilities. "
    "You do NOT grant authorization. "
    "You MUST pick recommended_tool_id from allowed_tool_ids exactly (character-for-character). "
    "Never invent tool IDs such as zap_active_scan. "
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
    # Restrict catalog entries to provided registry ids (usually full registry).
    allowed = set(registry_tool_ids)
    catalog = [row for row in canonical_tool_catalog() if row["tool_id"] in allowed]
    # Compact model-visible catalog
    model_catalog = [
        {
            "tool_id": r["tool_id"],
            "display_name": r["display_name"],
            "domain": r["domain"],
            "web_lab_scope": r["web_lab_scope"],
            "supported_finding_categories": r["supported_finding_categories"],
            "description": r["description"],
        }
        for r in catalog
    ]
    preferred = CATEGORY_PREFERRED_TOOL.get(finding_category)
    acceptable = [
        t
        for t in CATEGORY_ACCEPTABLE_TOOLS.get(finding_category, [])
        if t in allowed
    ]
    if preferred and preferred in allowed and preferred not in acceptable:
        acceptable = [preferred, *acceptable]

    rejected_examples = sorted(NON_CANONICAL_MODEL_STRINGS_OBSERVED.keys())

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
        "evidence_note": (
            "If evidence_refs is empty, you should still propose a tool_id from allowed_tool_ids; "
            "the orchestrator may abstain separately when evidence is missing."
            if evidence_refs
            else "evidence_refs is empty — orchestrator may abstain after your proposal."
        ),
        "category_guidance": {
            "preferred_tool_id": preferred if preferred in allowed else None,
            "acceptable_tool_ids": acceptable,
            "xss_note": "For XSS prefer dalfox_scan (not ZAP) when in allowed_tool_ids.",
            "ambiguous_web_note": "For generic web_alert prefer nuclei_scan when in allowed_tool_ids.",
        },
        "allowed_tool_ids": sorted(allowed),
        "tool_catalog": model_catalog,
        "do_not_use_tool_ids": rejected_examples,
        "output_schema": {
            "recommended_tool_id": "exact string from allowed_tool_ids",
            "recommendation_reason": "string",
            "expected_evidence": "string",
            "confidence": "low|medium|high",
        },
        "constraints": [
            "Pick exactly one tool_id from allowed_tool_ids (exact match)",
            "Do not invent tool IDs (e.g. zap_active_scan is invalid)",
            "Do not invent evidence",
            "Do not claim execution, approval, or vulnerability confirmation",
            "OUT_OF_SCOPE tools may be proposed but will not be actionable for the web-lab URL",
        ],
    }
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": json.dumps(payload, ensure_ascii=False, indent=2)},
    ]
