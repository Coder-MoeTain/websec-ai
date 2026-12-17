"""Status for the seven staging-pilot phases.

Scanner phases record imported evidence. This module does not crawl, scan,
or load model weights.
"""

from __future__ import annotations

from typing import Any


def build_phases(
    *,
    inventory: dict[str, Any],
    targets_supplied: bool,
    passive: dict[str, Any],
    active: dict[str, Any],
    static: dict[str, Any],
    predictions: dict[str, Any],
    finding_count: int,
    reviews: list[dict[str, Any]],
    ai_metrics: dict[str, Any],
) -> list[dict[str, Any]]:
    scored = int((predictions.get("summary") or {}).get("scored") or 0)
    return [
        _phase(
            1,
            "application_discovery",
            "recorded" if targets_supplied else "not_run",
            "In-scope and refused URLs from the supplied list. Discovery does not establish coverage."
            if targets_supplied else "No target list was supplied.",
            {"in_scope": inventory.get("in_scope_count", 0), "refused": inventory.get("refused_count", 0)},
        ),
        _dast_phase(2, "passive", passive),
        _dast_phase(3, "active", active),
        _phase(
            4,
            "static_analysis_and_ai",
            _static_ai_status(static, scored),
            "Static findings are imported. Source snippets are scored only when a predictor is supplied.",
            {"static_findings": len(static.get("findings") or []), "snippets_scored": scored},
        ),
        _phase(
            5, "correlation", "recorded",
            "DAST, static analysis, and model confidence stay separate." if finding_count
            else "Correlation ran, but no findings or scored snippets were available to link.",
            {"records": finding_count},
        ),
        _phase(
            6,
            "manual_validation",
            "recorded" if reviews else "not_run",
            "A reviewer status is required before a finding is confirmed." if reviews else "No manual reviews were supplied.",
            {"reviews": len(reviews)},
        ),
        _phase(
            7,
            "evaluation",
            "recorded" if ai_metrics.get("status") == "computed" else "not_run",
            "Precision and recall use adjudicated labels only." if ai_metrics.get("status") == "computed"
            else ai_metrics.get("reason", "No adjudicated model results are available."),
            {"ai_status": ai_metrics.get("status")},
        ),
    ]


def _dast_phase(number: int, kind: str, batch: dict[str, Any]) -> dict[str, Any]:
    status = _import_status(batch)
    if status == "recorded":
        detail = "Imported evidence only. A recorded batch does not establish tested endpoint coverage."
    elif status == "rejected":
        detail = "Import rejected. See the saved DAST result for validation errors."
    else:
        detail = batch.get("reason") or "No evidence was supplied."
    return _phase(number, f"{kind}_dast", status, detail, {"findings": len(batch.get("findings") or [])})


def _import_status(batch: dict[str, Any]) -> str:
    status = batch.get("status")
    if status == "accepted":
        return "recorded"
    if status == "rejected":
        return "rejected"
    return "not_run"


def _static_ai_status(static: dict[str, Any], scored: int) -> str:
    if static.get("status") == "rejected":
        return "rejected"
    if static.get("status") == "accepted" or scored:
        return "recorded"
    return "not_run"


def _phase(number: int, name: str, status: str, detail: str, counts: dict[str, Any]) -> dict[str, Any]:
    return {"phase": number, "name": name, "status": status, "detail": detail, "counts": counts}
