"""Join DAST, static-analysis, and model records without merging their confidence."""

from __future__ import annotations

from typing import Any

FINAL_STATUSES = {
    "confirmed",
    "likely",
    "false_positive",
    "not_reproducible",
    "not_tested",
    "accepted_risk",
}


def correlate(
    dast_findings: list[dict[str, Any]],
    static_findings: list[dict[str, Any]],
    predictions: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    used_predictions: set[str] = set()
    correlated: list[dict[str, Any]] = []
    for finding in static_findings:
        matches = [item for item in predictions if _same_location(finding, item)]
        for item in matches:
            used_predictions.add(str(item.get("snippet_id")))
        correlated.append(_record(f"static:{finding.get('finding_id')}", static=finding, ai=matches))
    for finding in dast_findings:
        correlated.append(_record(f"dast:{finding.get('finding_id')}", dast=finding))
    for prediction in predictions:
        if str(prediction.get("snippet_id")) in used_predictions:
            continue
        if prediction.get("status") != "scored":
            continue
        correlated.append(_record(f"ai:{prediction.get('snippet_id')}", ai=[prediction]))
    return correlated


def apply_validation(findings: list[dict[str, Any]], reviews: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_id = {str(item.get("finding_id")): item for item in reviews}
    reviewed: list[dict[str, Any]] = []
    for finding in findings:
        review = by_id.get(str(finding["finding_id"]))
        errors = _review_errors(finding, review)
        status = None if review is None or errors else review.get("status")
        published = status == "confirmed" and not errors
        reviewed.append(
            {
                **finding,
                "manual_status": status or "not_tested",
                "review_errors": errors,
                "review": None if errors else review,
                "published_as_confirmed": published,
            }
        )
    return reviewed


def _record(
    finding_id: str,
    *,
    dast: dict[str, Any] | None = None,
    static: dict[str, Any] | None = None,
    ai: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "finding_id": finding_id,
        "application": (static or dast or {}).get("application"),
        "commit": (static or {}).get("commit"),
        "dast": _dast_view(dast) if dast else None,
        "static": _static_view(static) if static else None,
        "ai": [_ai_view(item) for item in ai or []],
        "confidences_separate": True,
        "model_prediction_may_confirm": False,
        "published_as_confirmed": False,
        "manual_status": "not_tested",
    }


def _review_errors(finding: dict[str, Any], review: dict[str, Any] | None) -> list[str]:
    if review is None:
        return []
    status = review.get("status")
    if status not in FINAL_STATUSES:
        return ["manual status must be confirmed, likely, false_positive, not_reproducible, not_tested, or accepted_risk"]
    if status != "confirmed":
        return []
    errors: list[str] = []
    if review.get("reproduced") is not True:
        errors.append("a confirmed finding must be reproduced")
    if review.get("target_affected") is not True:
        errors.append("a confirmed finding must affect the staging target")
    if review.get("safe_to_reproduce") is not True:
        errors.append("a confirmed finding must be reproducible without harming data or availability")
    evidence = str(review.get("evidence_ref") or "").strip()
    if not evidence:
        errors.append("a confirmed finding needs an evidence reference")
    elif evidence.lower().startswith(("ai:", "model:")):
        errors.append("model output is not independent confirmation evidence")
    if review.get("independent_reproduction") is not True:
        errors.append("confirmation requires reviewer reproduction independent of the model score")
    if review.get("duplicate_of"):
        errors.append("a duplicate is not published as a separate confirmed finding")
    if not finding.get("dast") and not finding.get("static"):
        errors.append("an AI-only signal cannot be published as a confirmed vulnerability")
    return errors


def _same_location(static: dict[str, Any], prediction: dict[str, Any]) -> bool:
    if prediction.get("static_finding_id") and prediction.get("static_finding_id") == static.get("finding_id"):
        return True
    return (
        static.get("commit")
        and static.get("commit") == prediction.get("commit")
        and static.get("path") == prediction.get("path")
        and static.get("start_line") == prediction.get("start_line")
        and static.get("end_line") == prediction.get("end_line")
    )


def _dast_view(finding: dict[str, Any]) -> dict[str, Any]:
    return {
        "finding_id": finding.get("finding_id"),
        "url": finding.get("url"),
        "method": finding.get("method"),
        "parameter": finding.get("parameter"),
        "category": finding.get("category"),
        "evidence_ref": finding.get("evidence_ref"),
        "phase": finding.get("phase"),
    }


def _static_view(finding: dict[str, Any]) -> dict[str, Any]:
    return {
        "finding_id": finding.get("finding_id"),
        "rule_id": finding.get("rule_id"),
        "tool": finding.get("tool"),
        "title": finding.get("title"),
        "cwe": finding.get("cwe"),
        "repository": finding.get("repository"),
        "commit": finding.get("commit"),
        "path": finding.get("path"),
        "start_line": finding.get("start_line"),
        "end_line": finding.get("end_line"),
        "severity": finding.get("severity"),
        "confidence": finding.get("confidence"),
        "dataflow": finding.get("dataflow"),
        "evidence_ref": finding.get("evidence_ref"),
    }


def _ai_view(prediction: dict[str, Any]) -> dict[str, Any]:
    return {
        "snippet_id": prediction.get("snippet_id"),
        "label_name": prediction.get("label_name"),
        "p_vulnerable": prediction.get("p_vulnerable"),
        "p_secure": prediction.get("p_secure"),
        "classification_threshold": prediction.get("classification_threshold"),
        "checkpoint_sha256": prediction.get("checkpoint_sha256"),
        "model_version": prediction.get("model_version"),
        "truncated": prediction.get("truncated"),
        "latency_ms": prediction.get("latency_ms"),
        "confirms_vulnerability": False,
    }
