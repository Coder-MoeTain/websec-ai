"""Ask FROZEN for a tool recommendation — gated; never executes scanners.

Default path uses a FROZEN-compatible offline policy (adapter identity verified
when available) so Command Center can show recommendations without GPU inference.
Live GPU inference uses the existing generate_completion path only when the
infer gate is open — adapter code is not modified.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from research.finding_recommendation_v1.classify import classify_finding
from research.finding_recommendation_v1.prompt import build_recommendation_messages
from research.finding_recommendation_v1.validate import known_tool_ids
from research.practical.task_6_23.paths import EXPECTED_ADAPTER_SHA256

MODEL_IDENTITY = "FROZEN Qwen3.5-9B Base + LoRA"


def _parse_json_object(raw: str) -> dict[str, Any] | None:
    text = (raw or "").strip()
    if not text:
        return None
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        pass
    m = re.search(r"\{[\s\S]*\}", text)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        return None


def verify_frozen_identity() -> dict[str, Any]:
    """Confirm FROZEN adapter anchor without loading GPU weights."""
    try:
        from research.practical.task_6_23.paths import verify_frozen_adapter

        digest = verify_frozen_adapter()
        return {
            "ok": True,
            "adapter_sha256": digest,
            "expected_adapter_sha256": EXPECTED_ADAPTER_SHA256,
            "model_identity": MODEL_IDENTITY,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "adapter_sha256": None,
            "expected_adapter_sha256": EXPECTED_ADAPTER_SHA256,
            "model_identity": MODEL_IDENTITY,
            "error": str(exc)[:240],
        }


def offline_policy_proposal(
    finding: dict[str, Any],
    *,
    evidence_refs: list[str],
) -> dict[str, Any]:
    """Deterministic FROZEN-compatible recommendation when GPU infer is gated off.

    Uses registry alignment mapping v2 preferred tools (canonical IDs only).
    """
    from research.finding_recommendation_v1.registry_alignment import preferred_tool_for_category

    clf = classify_finding(finding)
    category = clf["finding_category"]
    tool_id = preferred_tool_for_category(category)
    title = (
        finding.get("alert")
        or finding.get("normalized_title")
        or finding.get("title")
        or category
    )
    reason = (
        f"Additional evidence may help assess the scanner-reported condition "
        f"classified as {category}. Preferred canonical tool from mapping v2: {tool_id}."
    )
    expected = (
        f"Corroborating observations from {tool_id} linked to existing evidence refs "
        f"({len(evidence_refs)} ref(s)); not a confirmation."
    )
    return {
        "recommended_tool_id": tool_id,
        "recommendation_reason": reason,
        "expected_evidence": expected,
        "confidence": "medium",
        "finding_category": category,
        "finding_title": str(title),
        "recommendation_source": "frozen_compatible_offline_policy",
        "inference_mode": "GATED_OFFLINE_POLICY",
        "mapping_version": "tool_mapping_v2.0.0",
        "raw_response": None,
        "prompt_sha256": None,
    }


def ask_frozen_model(
    *,
    finding: dict[str, Any],
    finding_category: str,
    evidence_refs: list[str],
    session_id: str,
    allow_live_infer: bool = False,
    injected_model_response: str | None = None,
) -> dict[str, Any]:
    """Request a recommendation from FROZEN (or offline policy / injected test response).

    Never launches scanners. Does not modify the model adapter.
    """
    identity = verify_frozen_identity()
    tool_ids = sorted(known_tool_ids())
    messages = build_recommendation_messages(
        finding=finding,
        finding_category=finding_category,
        evidence_refs=evidence_refs,
        registry_tool_ids=tool_ids,
        session_id=session_id,
    )
    prompt_sha = hashlib.sha256(
        json.dumps(messages, sort_keys=True, ensure_ascii=False).encode()
    ).hexdigest()

    # Test / operator-supplied parsed response (still validated downstream).
    if injected_model_response is not None:
        parsed = _parse_json_object(injected_model_response)
        return {
            "ok": bool(parsed),
            "parsed": parsed or {},
            "raw_response": injected_model_response,
            "prompt_sha256": prompt_sha,
            "recommendation_source": "frozen_model_injected_response",
            "inference_mode": "INJECTED_FOR_VALIDATION",
            "model_identity": MODEL_IDENTITY,
            "adapter_check": identity,
            "executes_tools": False,
        }

    if not allow_live_infer:
        offline = offline_policy_proposal(finding, evidence_refs=evidence_refs)
        return {
            "ok": True,
            "parsed": {
                "recommended_tool_id": offline["recommended_tool_id"],
                "recommendation_reason": offline["recommendation_reason"],
                "expected_evidence": offline["expected_evidence"],
                "confidence": offline["confidence"],
            },
            "raw_response": None,
            "prompt_sha256": prompt_sha,
            "recommendation_source": offline["recommendation_source"],
            "inference_mode": offline["inference_mode"],
            "model_identity": MODEL_IDENTITY,
            "adapter_check": identity,
            "finding_category": offline["finding_category"],
            "finding_title": offline["finding_title"],
            "executes_tools": False,
            "note": (
                "Live FROZEN GPU inference gated off; offline policy used. "
                "Adapter identity check recorded when available."
            ),
        }

    # Live path — existing generate_completion only; adapter untouched.
    try:
        from research.practical.task_6_23.paths import BASE, FROZEN
        from research.rag.inference import generate_completion

        raw = generate_completion(
            messages,
            variant="sft",
            max_new_tokens=400,
            base_path=BASE,
            adapter_path=FROZEN,
        )
        parsed = _parse_json_object(raw) or {}
        return {
            "ok": bool(parsed.get("recommended_tool_id")),
            "parsed": parsed,
            "raw_response": raw,
            "prompt_sha256": prompt_sha,
            "recommendation_source": "frozen_model_live_infer",
            "inference_mode": "LIVE_FROZEN_INFER",
            "model_identity": MODEL_IDENTITY,
            "adapter_check": identity,
            "executes_tools": False,
        }
    except Exception as exc:  # noqa: BLE001
        offline = offline_policy_proposal(finding, evidence_refs=evidence_refs)
        return {
            "ok": True,
            "parsed": {
                "recommended_tool_id": offline["recommended_tool_id"],
                "recommendation_reason": offline["recommendation_reason"],
                "expected_evidence": offline["expected_evidence"],
                "confidence": offline["confidence"],
            },
            "raw_response": None,
            "prompt_sha256": prompt_sha,
            "recommendation_source": "frozen_compatible_offline_policy",
            "inference_mode": "LIVE_INFER_FAILED_FALLBACK",
            "model_identity": MODEL_IDENTITY,
            "adapter_check": identity,
            "finding_category": offline["finding_category"],
            "finding_title": offline["finding_title"],
            "executes_tools": False,
            "error": str(exc)[:240],
        }
