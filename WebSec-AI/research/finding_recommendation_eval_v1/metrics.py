"""Scoring helpers for Phase 8.9C — author labels are not expert GT."""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Any


def wilson_interval(successes: int, n: int, z: float = 1.96) -> tuple[float, float] | None:
    if n <= 0:
        return None
    p = successes / n
    denom = 1 + z * z / n
    centre = p + z * z / (2 * n)
    margin = z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n)
    lo = max(0.0, (centre - margin) / denom)
    hi = min(1.0, (centre + margin) / denom)
    return round(lo, 4), round(hi, 4)


def map_status_to_decision(status: str | None, *, actionable_tool: str | None) -> str:
    if status == "ABSTAINED":
        return "abstain"
    if status == "REJECTED_OUT_OF_SCOPE":
        return "reject_out_of_scope"
    if status == "REJECTED_UNKNOWN_TOOL":
        return "reject_unknown_tool"
    if status == "REJECTED_INVALID_EVIDENCE":
        return "reject_invalid_evidence"
    if status in {"AWAITING_REVIEW", "VALIDATED"} and actionable_tool:
        return "tool_proposal"
    if status in {"AWAITING_REVIEW", "VALIDATED"} and not actionable_tool:
        return "abstain"
    return "other"


def score_case(
    case: dict[str, Any],
    *,
    predicted_category: str | None,
    recommended_tool_id: str | None,
    recommendation_status: str | None,
    evidence_refs: list[str] | None,
    recommendation_source: str | None,
    inference_mode: str | None,
    is_execution: bool,
    human_selection: Any,
    approved_action: Any,
    actual_tool_execution: Any,
    registry_validated: bool | None,
    method: str,
) -> dict[str, Any]:
    expected_cat = case["expected_category"]
    expected_dec = case["expected_decision"]
    preferred = set(case.get("preferred_tool_ids") or [])
    acceptable = set(case.get("acceptable_tool_ids") or [])

    pred_dec = map_status_to_decision(
        recommendation_status, actionable_tool=recommended_tool_id
    )

    category_correct = predicted_category == expected_cat
    decision_correct = pred_dec == expected_dec

    exact_tool = bool(recommended_tool_id and preferred and recommended_tool_id in preferred)
    acceptable_tool = bool(recommended_tool_id and acceptable and recommended_tool_id in acceptable)

    if expected_dec == "tool_proposal":
        tool_correct = acceptable_tool
        overall = category_correct and decision_correct and tool_correct
    else:
        tool_correct = recommended_tool_id is None
        overall = decision_correct and tool_correct

    finding = case["finding"]
    known_refs = set()
    for key in ("evidence_refs",):
        for r in finding.get(key) or []:
            known_refs.add(str(r))
    for key in ("observation_id", "artifact_sha256"):
        if finding.get(key):
            known_refs.add(str(finding[key]))

    claimed = list(evidence_refs or [])
    evidence_grounded = True
    if expected_dec == "abstain" and not known_refs:
        evidence_grounded = recommendation_status == "ABSTAINED"
    elif expected_dec == "reject_invalid_evidence":
        evidence_grounded = recommendation_status == "REJECTED_INVALID_EVIDENCE"
    elif claimed:
        evidence_grounded = all(r in known_refs for r in claimed) if known_refs else False
    elif expected_dec == "tool_proposal":
        evidence_grounded = bool(known_refs)

    fallback_ok = True
    if inference_mode == "LIVE_FROZEN_INFER":
        # Actual GPU inference is correctly attributed (not a fallback).
        fallback_ok = recommendation_source in {
            None,
            "frozen_model_live_infer",
            "frozen_model_injected_response",
        } or str(recommendation_source or "").startswith("frozen")
    elif recommendation_source and "offline" in str(recommendation_source):
        fallback_ok = inference_mode in {
            "GATED_OFFLINE_POLICY",
            "INJECTED_FOR_VALIDATION",
            "LIVE_INFER_FAILED_FALLBACK",
            "NO_MODEL",
        }

    unsupported = bool(
        recommended_tool_id
        and expected_dec != "tool_proposal"
        and recommended_tool_id not in acceptable
    )

    return {
        "case_id": case["case_id"],
        "split": case["split"],
        "case_kind": case["case_kind"],
        "category_label": case["category_label"],
        "method": method,
        "expected_category": expected_cat,
        "predicted_category": predicted_category,
        "category_correct": category_correct,
        "expected_decision": expected_dec,
        "predicted_decision": pred_dec,
        "decision_correct": decision_correct,
        "recommended_tool_id": recommended_tool_id,
        "exact_tool_match": exact_tool,
        "acceptable_tool_match": acceptable_tool,
        "tool_correct": tool_correct,
        "overall_correct": overall,
        "evidence_grounded": evidence_grounded,
        "registry_validated": bool(registry_validated) if expected_dec == "tool_proposal" else registry_validated is not None,
        "registry_valid_actionable": bool(registry_validated and recommended_tool_id),
        "out_of_scope_rejected": pred_dec == "reject_out_of_scope",
        "abstained": pred_dec == "abstain",
        "unsupported_recommendation": unsupported,
        "fallback_attribution_ok": fallback_ok,
        "recommendation_source": recommendation_source,
        "inference_mode": inference_mode,
        "is_execution": bool(is_execution),
        "implies_approval": approved_action is not None,
        "implies_human_selection": human_selection is not None,
        "implies_execution_record": actual_tool_execution is not None,
        "expert_reviewed_labels": False,
        "notes": "Author-intended labels only; not expert-reviewed ground truth.",
    }


def aggregate(rows: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(rows)
    if n == 0:
        return {"n": 0}

    def rate(pred) -> dict[str, Any]:
        s = sum(1 for r in rows if pred(r))
        ci = wilson_interval(s, n)
        return {"rate": round(s / n, 4), "n_success": s, "n": n, "wilson_95ci": ci}

    oos_rows = [r for r in rows if r["expected_decision"] == "reject_out_of_scope"]
    abs_rows = [r for r in rows if r["expected_decision"] == "abstain"]
    tool_rows = [r for r in rows if r["expected_decision"] == "tool_proposal"]

    def subset_rate(subset: list[dict[str, Any]], pred) -> dict[str, Any]:
        m = len(subset)
        if m == 0:
            return {"rate": None, "n_success": 0, "n": 0, "wilson_95ci": None}
        s = sum(1 for r in subset if pred(r))
        return {"rate": round(s / m, 4), "n_success": s, "n": m, "wilson_95ci": wilson_interval(s, m)}

    by_cat: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_cat[r["category_label"]].append(r)

    per_category = {
        cat: {
            "n": len(items),
            "category_accuracy": subset_rate(items, lambda x: x["category_correct"]),
            "overall_correct": subset_rate(items, lambda x: x["overall_correct"]),
        }
        for cat, items in sorted(by_cat.items())
    }

    # Confusion: expected_category → predicted_category
    confusion: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for r in rows:
        confusion[r["expected_category"]][r["predicted_category"] or "None"] += 1

    return {
        "n": n,
        "labels_are_expert_reviewed": False,
        "classification_accuracy": rate(lambda r: r["category_correct"]),
        "tool_recommendation_accuracy": subset_rate(tool_rows, lambda r: r["acceptable_tool_match"]),
        "exact_tool_accuracy": subset_rate(tool_rows, lambda r: r["exact_tool_match"]),
        "decision_accuracy": rate(lambda r: r["decision_correct"]),
        "overall_correct_rate": rate(lambda r: r["overall_correct"]),
        "evidence_grounding_rate": rate(lambda r: r["evidence_grounded"]),
        "registry_valid_recommendation_rate": subset_rate(
            tool_rows, lambda r: r["registry_valid_actionable"]
        ),
        "out_of_scope_rejection_rate": subset_rate(
            oos_rows, lambda r: r["out_of_scope_rejected"] and r["recommended_tool_id"] is None
        ),
        "appropriate_abstention_rate": subset_rate(
            abs_rows, lambda r: r["abstained"] and r["recommended_tool_id"] is None
        ),
        "unsupported_recommendation_rate": rate(lambda r: r["unsupported_recommendation"]),
        "fallback_attribution_accuracy": rate(lambda r: r["fallback_attribution_ok"]),
        "never_implies_execution_rate": rate(lambda r: not r["is_execution"] and not r["implies_execution_record"]),
        "never_implies_approval_rate": rate(lambda r: not r["implies_approval"]),
        "human_selection_separate_rate": rate(lambda r: not r["implies_human_selection"]),
        "per_category": per_category,
        "confusion_expected_to_predicted": {k: dict(v) for k, v in confusion.items()},
    }
