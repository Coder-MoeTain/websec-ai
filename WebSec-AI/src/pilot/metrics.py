"""Pilot metrics from adjudicated labels.

Scores are computed only for snippets a reviewer labeled. They are not used
to choose or change the classification threshold.
"""

from __future__ import annotations

from typing import Any

from src.evaluation.binary import binary_evaluation

COVERAGE_AREAS = (
    {"area": "authentication", "approach": "Test-account login and session checks", "automated": False},
    {"area": "authorization_idor", "approach": "Compare permitted and unauthorized test-account access", "automated": False},
    {"area": "sql_injection", "approach": "Controlled scanner checks and source-code review", "automated": False},
    {"area": "xss", "approach": "Non-destructive reflection checks", "automated": False},
    {"area": "ssrf", "approach": "Controlled lab-only validation with restricted egress", "automated": False},
    {"area": "file_upload", "approach": "Test files in isolated staging storage", "automated": False},
    {"area": "path_traversal", "approach": "Safe test fixtures and source review", "automated": False},
    {"area": "security_misconfiguration", "approach": "Passive DAST and configuration review", "automated": "passive_only"},
    {"area": "sensitive_disclosure", "approach": "Response and error analysis", "automated": "passive_only"},
    {"area": "business_logic", "approach": "Manual workflow testing with synthetic data", "automated": False},
)


def ai_metrics(adjudications: list[dict[str, Any]], predictions: list[dict[str, Any]]) -> dict[str, Any]:
    by_id = {str(item.get("snippet_id")): item for item in predictions if item.get("status") == "scored"}
    paired = []
    for item in adjudications:
        prediction = by_id.get(str(item.get("snippet_id")))
        if prediction is None or item.get("vulnerable") not in (0, 1):
            continue
        paired.append((item, prediction))
    if not paired:
        return {
            "status": "not_run",
            "reason": "Adjudicated labels and scored source snippets are both required.",
            "threshold_adjusted": False,
        }
    overall = _score_pairs(paired)
    by_language: dict[str, Any] = {}
    languages = sorted({str(item.get("language") or "unknown") for item, _ in paired})
    for language in languages:
        subset = [(item, prediction) for item, prediction in paired if str(item.get("language") or "unknown") == language]
        by_language[language] = _score_pairs(subset)
    return {
        "status": "computed",
        "threshold_adjusted": False,
        "samples": len(paired),
        "overall": overall,
        "by_language": by_language,
        "note": "Pilot adjudication is held out from training and threshold calibration.",
    }


def dast_metrics(endpoints: list[dict[str, Any]], findings: list[dict[str, Any]], reviews: list[dict[str, Any]]) -> dict[str, Any]:
    unique = {}
    for finding in findings:
        key = (
            finding.get("url"),
            finding.get("method"),
            finding.get("category"),
            finding.get("parameter"),
        )
        unique.setdefault(key, finding)
    review_by_id = {str(item.get("finding_id")): item for item in reviews}
    confirmed = 0
    false_positives = 0
    for finding in unique.values():
        review = review_by_id.get(f"dast:{finding.get('finding_id')}")
        if not review:
            continue
        if review.get("manual_status") == "confirmed" and review.get("published_as_confirmed"):
            confirmed += 1
        if review.get("manual_status") == "false_positive":
            false_positives += 1
    tested = sum(1 for endpoint in endpoints if endpoint.get("tested"))
    return {
        "endpoints_discovered": len(endpoints),
        "endpoints_tested": tested,
        "findings_generated": len(findings),
        "unique_findings": len(unique),
        "manually_confirmed": confirmed,
        "false_positives": false_positives,
        "coverage": coverage_status(findings, reviews),
    }


def hybrid_metrics(findings: list[dict[str, Any]]) -> dict[str, Any]:
    confirmed = [item for item in findings if item.get("published_as_confirmed")]
    both = [item for item in confirmed if item.get("dast") and item.get("static")]
    dast_only = [item for item in confirmed if item.get("dast") and not item.get("static")]
    static_only = [item for item in confirmed if item.get("static") and not item.get("dast")]
    ai_priority = [
        item
        for item in confirmed
        if item.get("static")
        and any(prediction.get("label_name") == "vulnerable" for prediction in item.get("ai") or [])
    ]
    return {
        "confirmed_by_dast_and_static": len(both),
        "confirmed_dast_only": len(dast_only),
        "confirmed_static_only": len(static_only),
        "confirmed_where_ai_marked_source_vulnerable": len(ai_priority),
        "ai_only_published_as_confirmed": sum(
            1 for item in findings if item.get("published_as_confirmed") and not item.get("dast") and not item.get("static")
        ),
        "note": "Alert volume is not a detection-quality metric.",
    }


def coverage_status(findings: list[dict[str, Any]], reviews: list[dict[str, Any]]) -> list[dict[str, Any]]:
    reviewed_categories = set()
    review_by_id = {str(item.get("finding_id")): item for item in reviews}
    for finding in findings:
        review = review_by_id.get(f"dast:{finding.get('finding_id')}") or review_by_id.get(str(finding.get("finding_id")))
        if review and review.get("manual_status") not in (None, "not_tested"):
            if finding.get("category"):
                reviewed_categories.add(finding["category"])
    rows = []
    for area in COVERAGE_AREAS:
        status = "reviewed" if area["area"] in reviewed_categories else "not_tested"
        rows.append({**area, "status": status})
    return rows


def _score_pairs(paired: list[tuple[dict[str, Any], dict[str, Any]]]) -> dict[str, Any]:
    y_true = [int(item["vulnerable"]) for item, _ in paired]
    y_pred = [int(prediction["label"]) for _, prediction in paired]
    y_score = [float(prediction["p_vulnerable"]) for _, prediction in paired]
    metrics = binary_evaluation(y_true, y_pred, y_score)
    matrix = metrics.get("confusion_matrix", {}).get("matrix")
    true_negative = false_positive = false_negative = true_positive = None
    if matrix and len(matrix) == 2:
        true_negative, false_positive = matrix[0]
        false_negative, true_positive = matrix[1]
    latencies = [prediction.get("latency_ms") for _, prediction in paired if isinstance(prediction.get("latency_ms"), (int, float))]
    truncated = sum(1 for _, prediction in paired if prediction.get("truncated"))
    metrics.update(
        {
            "true_positive": true_positive,
            "false_positive": false_positive,
            "true_negative": true_negative,
            "false_negative": false_negative,
            "mean_latency_ms": (sum(latencies) / len(latencies)) if latencies else None,
            "truncation_rate": truncated / len(paired) if paired else None,
        }
    )
    return metrics
