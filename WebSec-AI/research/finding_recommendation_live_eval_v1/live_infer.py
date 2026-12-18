"""Actual FROZEN inference for 8.9E — no offline fallback, no fabricated raw output."""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any

from research.finding_recommendation_v1.classify import classify_finding
from research.finding_recommendation_v1.evidence import extract_evidence_refs
from research.finding_recommendation_v1.infer import MODEL_IDENTITY, _parse_json_object
from research.finding_recommendation_v1.prompt import build_recommendation_messages
from research.finding_recommendation_v1.validate import known_tool_ids, validate_recommendation_payload
from research.finding_recommendation_live_eval_v1.preflight import GENERATION_CONFIG
from research.practical.task_6_23.paths import BASE, FROZEN, verify_frozen_adapter
from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs

NOT_RECORDED = "NOT RECORDED"


def run_frozen_live_case(
    finding: dict[str, Any],
    *,
    case_id: str,
    allow_live_infer: bool,
) -> dict[str, Any]:
    """Run one live FROZEN recommendation.

    When allow_live_infer is False, returns BLOCKED without calling GPU and without
    fabricating raw completions. Does not fall back to offline policy for this method.
    """
    clf = classify_finding(finding)
    evidence_refs = extract_evidence_refs(finding)
    session_id = f"live89e_{case_id}"
    messages = build_recommendation_messages(
        finding=finding,
        finding_category=clf["finding_category"],
        evidence_refs=evidence_refs,
        registry_tool_ids=sorted(known_tool_ids()),
        session_id=session_id,
    )
    prompt_sha = hashlib.sha256(
        json.dumps(messages, sort_keys=True, ensure_ascii=False).encode()
    ).hexdigest()

    base: dict[str, Any] = {
        "case_id": case_id,
        "model_identity": MODEL_IDENTITY,
        "adapter_path": str(FROZEN).replace("\\", "/"),
        "base_path": str(BASE).replace("\\", "/"),
        "predicted_category": clf["finding_category"],
        "prompt_sha256": prompt_sha,
        "generation_config": dict(GENERATION_CONFIG),
        "evidence_refs": evidence_refs,
        "executes_tools": False,
        "is_execution": False,
        "raw_model_completion": None,
        "raw_model_completion_recorded": False,
        "parsed_recommendation": None,
        "recommended_tool_id": None,
        "recommendation_status": None,
        "registry_validated": False,
        "abstained": False,
        "inference_error": None,
        "error_status": None,
        "started_at": None,
        "completed_at": None,
        "latency_ms": None,
        "inference_mode": None,
    }

    if not allow_live_infer:
        return {
            **base,
            "inference_mode": "BLOCKED_PENDING_GPU_APPROVAL",
            "error_status": "BLOCKED_PENDING_GPU_APPROVAL",
            "inference_error": "GPU authorization not granted; live inference not started",
            "raw_model_completion": None,
            "raw_model_completion_recorded": False,
            "note": "Raw completion not fabricated. Offline policy not substituted into this method.",
        }

    # Authorized path
    try:
        adapter_sha = verify_frozen_adapter()
    except Exception as exc:  # noqa: BLE001
        return {
            **base,
            "inference_mode": "LIVE_INFER_ABORTED",
            "error_status": "ADAPTER_VERIFY_FAILED",
            "inference_error": str(exc)[:400],
            "raw_model_completion": None,
            "raw_model_completion_recorded": False,
        }

    base["adapter_sha256"] = adapter_sha
    started = time.perf_counter()
    started_iso = None
    completed_iso = None
    try:
        from datetime import datetime, timezone

        from research.rag.inference import generate_completion

        started_iso = datetime.now(timezone.utc).isoformat()
        raw = generate_completion(
            messages,
            variant=GENERATION_CONFIG["variant"],
            max_new_tokens=int(GENERATION_CONFIG["max_new_tokens"]),
            base_path=BASE,
            adapter_path=FROZEN,
        )
        completed_iso = datetime.now(timezone.utc).isoformat()
        latency_ms = int((time.perf_counter() - started) * 1000)
        parsed = _parse_json_object(raw) if isinstance(raw, str) else None
        parse_ok = bool(parsed and parsed.get("recommended_tool_id"))
        tool_id = (parsed or {}).get("recommended_tool_id") if parsed else None

        validation = validate_recommendation_payload(
            finding=finding,
            recommended_tool_id=tool_id,
            evidence_refs=evidence_refs,
            registry=UnifiedToolRegistry(build_default_specs()),
        )
        status = validation["recommendation_status"]
        actionable = tool_id if validation["ok"] else None
        abstained = status == "ABSTAINED"

        return {
            **base,
            "inference_mode": "LIVE_FROZEN_INFER",
            "started_at": started_iso,
            "completed_at": completed_iso,
            "latency_ms": latency_ms,
            "raw_model_completion": raw if isinstance(raw, str) else json.dumps(raw, default=str),
            "raw_model_completion_recorded": True,
            "parsed_recommendation": parsed,
            "parse_ok": parse_ok,
            "recommended_tool_id": actionable,
            "proposed_tool_id": tool_id,
            "recommendation_status": status,
            "registry_validated": bool(validation.get("registry_validated")),
            "validation_reason": validation.get("reason"),
            "abstained": abstained,
            "error_status": None if parse_ok or validation["ok"] or abstained else "PARSE_OR_VALIDATION_ISSUE",
            "inference_error": None,
            "recommendation_source": "frozen_model_live_infer",
        }
    except Exception as exc:  # noqa: BLE001
        completed_iso = completed_iso  # may be None — do not fabricate
        latency_ms = int((time.perf_counter() - started) * 1000)
        return {
            **base,
            "adapter_sha256": adapter_sha,
            "inference_mode": "LIVE_INFER_FAILED",
            "started_at": started_iso,
            "completed_at": completed_iso,  # None if failed before completion stamp
            "latency_ms": latency_ms,
            "raw_model_completion": None,
            "raw_model_completion_recorded": False,
            "error_status": "INFERENCE_EXCEPTION",
            "inference_error": str(exc)[:500],
            "note": "Raw completion unavailable; not fabricated. No offline substitution in live method.",
        }
