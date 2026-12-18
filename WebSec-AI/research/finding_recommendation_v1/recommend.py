"""Orchestrate finding → classification → FROZEN ask → registry validation → store."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from research.finding_recommendation_v1.classify import classify_finding
from research.finding_recommendation_v1.evidence import extract_evidence_refs
from research.finding_recommendation_v1.infer import ask_frozen_model
from research.finding_recommendation_v1.schema import FindingToolRecommendation
from research.finding_recommendation_v1.store import STORE
from research.finding_recommendation_v1.validate import validate_recommendation_payload
from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _finding_id(finding: dict[str, Any]) -> str:
    return str(
        finding.get("finding_id")
        or finding.get("normalized_finding_id")
        or finding.get("original_finding_id")
        or ""
    )


def analyze_finding(
    finding: dict[str, Any],
    *,
    allow_live_infer: bool = False,
    injected_model_response: str | None = None,
    persist: bool = True,
    registry: UnifiedToolRegistry | None = None,
) -> dict[str, Any]:
    """Produce one recommendation for a finding. Does not execute tools."""
    fid = _finding_id(finding)
    if not fid:
        raise ValueError("finding_id_required")

    clf = classify_finding(finding)
    evidence_refs = extract_evidence_refs(finding)
    session_id = f"rec_{fid[:24]}"

    parent = STORE.append_activity(
        category="FINDING_ANALYZED",
        summary=f"Analyzed finding {fid} as {clf['finding_category']}",
        component="finding_classifier",
        component_class="ORCHESTRATOR",
        outcome="INFO",
        details={
            "finding_id": fid,
            "finding_category": clf["finding_category"],
            "evidence_ref_count": len(evidence_refs),
            "is_execution": False,
        },
        links={"finding_id": fid},
        session_id=session_id,
    ) if persist else None

    infer = ask_frozen_model(
        finding=finding,
        finding_category=clf["finding_category"],
        evidence_refs=evidence_refs,
        session_id=session_id,
        allow_live_infer=allow_live_infer,
        injected_model_response=injected_model_response,
    )
    parsed = infer.get("parsed") or {}
    tool_id = parsed.get("recommended_tool_id") or clf["suggested_tool_id"]
    reason = str(
        parsed.get("recommendation_reason")
        or "Additional evidence may help assess the scanner-reported condition."
    )
    expected = str(
        parsed.get("expected_evidence")
        or f"Further observations from {tool_id} linked to existing evidence."
    )
    confidence = parsed.get("confidence") if parsed.get("confidence") in {"low", "medium", "high"} else "medium"
    title = str(
        infer.get("finding_title")
        or finding.get("alert")
        or finding.get("normalized_title")
        or finding.get("title")
        or clf["finding_category"]
    )
    category = str(infer.get("finding_category") or clf["finding_category"])

    if persist:
        STORE.append_activity(
            category="MODEL_INFERENCE_COMPLETED"
            if infer.get("inference_mode") == "LIVE_FROZEN_INFER"
            else "TOOL_PROPOSAL_GENERATED",
            summary=f"Recommendation candidate tool={tool_id} for finding {fid}",
            component="frozen_model_p2",
            component_class="MODEL",
            outcome="INFO",
            tool_name=tool_id,
            parent_event_id=(parent or {}).get("event_id"),
            details={
                "finding_id": fid,
                "recommended_tool_id": tool_id,
                "recommendation_source": infer.get("recommendation_source"),
                "inference_mode": infer.get("inference_mode"),
                "model_identity": infer.get("model_identity"),
                "prompt_sha256": infer.get("prompt_sha256"),
                "is_execution": False,
                "executes_tools": False,
            },
            links={
                "finding_id": fid,
                "proposal_id": f"prop_{fid[:20]}",
            },
            session_id=session_id,
        )

    validation = validate_recommendation_payload(
        finding=finding,
        recommended_tool_id=tool_id,
        evidence_refs=evidence_refs,
        registry=registry or UnifiedToolRegistry(build_default_specs()),
    )

    status = validation["recommendation_status"]
    # Actionable recommended_tool_id only when registry+evidence validation passed.
    # Keep proposed tool in ai_recommendation for attribution; never imply approval/execution.
    if validation["ok"]:
        final_tool: str | None = tool_id
    else:
        final_tool = None

    rec_id = f"rec_{uuid4().hex[:16]}"
    ai_block = {
        "tool_id": tool_id,
        "proposed_tool_id": tool_id,
        "actionable_tool_id": final_tool,
        "reason": reason,
        "confidence": confidence,
        "source": infer.get("recommendation_source"),
        "inference_mode": infer.get("inference_mode"),
        "status": status,
        "validation_reason": validation.get("reason"),
    }

    rec = FindingToolRecommendation(
        recommendation_id=rec_id,
        finding_id=fid,
        finding_category=category,
        finding_title=title,
        recommended_tool_id=final_tool,
        recommendation_reason=reason
        if validation["ok"]
        else f"{reason} [validation: {validation.get('reason')}]",
        expected_evidence=expected,
        confidence=confidence,  # type: ignore[arg-type]
        authorization_requirement="REQUIRES_AUTHORIZATION",
        recommendation_status=status,  # type: ignore[arg-type]
        evidence_refs=list(validation.get("evidence_refs") or evidence_refs),
        ai_recommendation=ai_block,
        human_selection=None,
        approved_action=None,
        actual_tool_execution=None,
        model_identity=str(infer.get("model_identity") or "FROZEN Qwen3.5-9B Base + LoRA"),
        recommendation_source=str(infer.get("recommendation_source") or "frozen_compatible_offline_policy"),
        inference_mode=str(infer.get("inference_mode") or "GATED_OFFLINE_POLICY"),
        registry_validated=bool(validation.get("registry_validated")),
        is_execution=False,
        created_at=_utc_now(),
    )
    public = rec.to_public_dict()

    if persist:
        STORE.put(public)
        STORE.append_activity(
            category="TOOL_PROPOSAL_VALIDATED" if validation["ok"] else "TOOL_PROPOSAL_REJECTED",
            summary=(
                f"Recommendation {'validated' if validation['ok'] else 'rejected'} "
                f"tool={final_tool or tool_id} finding={fid}"
            ),
            component="recommendation_validator",
            component_class="ORCHESTRATOR",
            outcome="SUCCESS" if validation["ok"] else "REJECTED",
            tool_name=final_tool or tool_id,
            parent_event_id=(parent or {}).get("event_id"),
            details={
                "recommendation_id": rec_id,
                "finding_id": fid,
                "recommendation_status": status,
                "validation_reason": validation.get("reason"),
                "registry_validated": validation.get("registry_validated"),
                "is_execution": False,
                "human_selection": None,
                "approved_action": None,
                "actual_tool_execution": None,
            },
            links={
                "finding_id": fid,
                "proposal_id": rec_id,
            },
            session_id=session_id,
        )

    return public


def analyze_findings_bundle(
    findings: list[dict[str, Any]],
    *,
    limit: int = 12,
    allow_live_infer: bool = False,
    persist: bool = True,
) -> list[dict[str, Any]]:
    """Analyze up to ``limit`` findings. Never executes scanners."""
    out: list[dict[str, Any]] = []
    for finding in findings[:limit]:
        try:
            out.append(
                analyze_finding(
                    finding,
                    allow_live_infer=allow_live_infer,
                    persist=persist,
                )
            )
        except ValueError:
            continue
    return out


def list_recommendations() -> list[dict[str, Any]]:
    return STORE.list()


def recommendations_pack(
    *,
    findings_items: list[dict[str, Any]] | None = None,
    auto_analyze: bool = True,
    allow_live_infer: bool = False,
) -> dict[str, Any]:
    """Pack for Command Center API — recommendations never equal executions."""
    if auto_analyze and findings_items and not STORE.list():
        analyze_findings_bundle(
            findings_items,
            allow_live_infer=allow_live_infer,
            persist=True,
        )
    recs = STORE.list()
    return {
        "schema_version": "websec_finding_tool_recommendation_pack_v1",
        "executes_tools": False,
        "is_execution": False,
        "model_identity": "FROZEN Qwen3.5-9B Base + LoRA",
        "n_recommendations": len(recs),
        "recommendations": recs,
        "lifecycle_note": (
            "AI recommendation, human selection, approved action, and actual tool "
            "execution are separate fields. A recommendation is never an execution."
        ),
        "distinctions": {
            "ai_recommendation": "Model or offline-policy proposal",
            "human_selection": "Operator choice (unset until selected)",
            "approved_action": "Authorization-bound approval (unset until authorized)",
            "actual_tool_execution": "Recorded scanner run (unset; this phase does not execute)",
        },
    }
