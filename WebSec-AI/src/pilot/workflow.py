"""Assemble a shadow-mode staging pilot case from local JSON inputs.

The command reads files the operator already collected. It does not crawl,
open a scanner, load model weights, or modify the application under test.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.io_utils import write_json
from src.pilot.authorization import validate_authorization
from src.pilot.classify import classify_snippets
from src.pilot.correlate import apply_validation, correlate
from src.pilot.coverage import assign_endpoint_states, coverage_counts
from src.pilot.metrics import ai_metrics, coverage_status, dast_metrics, hybrid_metrics
from src.pilot.phases import build_phases
from src.pilot.report import render_report
from src.pilot.scope import partition_targets

DECISION = "experimental"


def run_case(case_dir: Path, output_dir: Path, predictor=None) -> dict[str, Any]:
    case_dir = Path(case_dir)
    output_dir = Path(output_dir)
    authorization = _read_json(case_dir / "authorization.json")
    errors = validate_authorization(authorization if isinstance(authorization, dict) else None)
    if errors:
        payload = {"status": "rejected", "decision": DECISION, "errors": errors}
        write_json(output_dir / "pilot_case.json", payload)
        return payload

    targets_supplied = (case_dir / "targets.json").is_file()
    targets = _read_list(case_dir / "targets.json")
    partitioned = partition_targets(targets, authorization)
    scan_requests = _read_list(case_dir / "scan_requests.json")

    passive = _accept_dast(case_dir / "dast_passive.json", authorization, phase="passive")
    active = _accept_dast(case_dir / "dast_active.json", authorization, phase="active")
    static = _accept_static(case_dir / "static_analysis.json")
    model = _model_identity(case_dir, predictor)
    snippets = _read_list(case_dir / "snippets.json")
    predictions = classify_snippets(
        snippets,
        model_version=(model or {}).get("model_version"),
        checkpoint_sha256=(model or {}).get("checkpoint_sha256"),
        classification_threshold=(model or {}).get("classification_threshold"),
        predictor=predictor,
    )
    dast_findings = [item for batch in (passive, active) for item in batch.get("findings") or []]
    endpoints = assign_endpoint_states(partitioned, scan_requests)
    counts = coverage_counts(endpoints)
    inventory = {
        "application": authorization["application_name"],
        "endpoints": endpoints,
        "in_scope": [item for item in endpoints if item.get("state") != "excluded"],
        "refused": [item for item in endpoints if item.get("state") == "excluded"],
        "in_scope_count": counts["in_scope"],
        "refused_count": counts["excluded"],
        "counts": counts,
        "note": "Tested coverage requires a completed request record with an evidence reference. Alerts do not establish coverage.",
    }
    correlated = correlate(dast_findings, static.get("findings") or [], predictions["predictions"])
    reviews = _read_list(case_dir / "manual_validation.json")
    reviewed = apply_validation(correlated, reviews)
    adjudications = _read_list(case_dir / "adjudications.json")
    ai = ai_metrics(adjudications, predictions["predictions"])
    dast = dast_metrics(endpoints, dast_findings, reviewed)
    hybrid = hybrid_metrics(reviewed)
    coverage = coverage_status(dast_findings, reviewed)
    phases = build_phases(
        inventory=inventory,
        targets_supplied=targets_supplied,
        passive=passive,
        active=active,
        static=static,
        predictions=predictions,
        finding_count=len(reviewed),
        reviews=reviews,
        ai_metrics=ai,
    )
    acceptance = _acceptance(inventory, passive, active, reviewed, ai, predictions)
    summary = _summary(inventory, reviewed, ai)
    report_case = {
        "authorization": _public_authorization(authorization),
        "summary": summary,
        "inventory": inventory,
        "findings": reviewed,
        "ai_metrics": ai,
        "hybrid": hybrid,
        "coverage": coverage,
        "review_count": len(reviews),
        "review_error_count": sum(len(item.get("review_errors") or []) for item in reviewed),
        "acceptance": acceptance,
        "phases": phases,
        "decision": DECISION,
    }
    write_json(output_dir / "endpoint_inventory.json", inventory)
    write_json(output_dir / "dast_passive_results.json", passive)
    write_json(output_dir / "dast_active_results.json", active)
    write_json(output_dir / "static_analysis_results.json", static)
    write_json(output_dir / "websec_ai_predictions.json", predictions)
    write_json(output_dir / "correlated_findings.json", {"findings": reviewed, "model_prediction_may_confirm": False})
    write_json(output_dir / "manual_validation_results.json", {"reviews": reviews, "findings": reviewed})
    write_json(output_dir / "pilot_metrics.json", {"ai": ai, "dast": dast, "hybrid": hybrid, "threshold_adjusted": False})
    write_json(output_dir / "acceptance.json", {"decision": DECISION, "checks": acceptance})
    write_json(output_dir / "phases.json", {"decision": DECISION, "phases": phases})
    report_path = output_dir / "pilot_report.md"
    report_path.write_text(render_report(report_case), encoding="utf-8")
    return {
        "status": "recorded",
        "decision": DECISION,
        "output_dir": str(output_dir),
        "acceptance": acceptance,
        "predictions": predictions,
    }


def _model_identity(case_dir: Path, predictor: Any) -> dict[str, Any]:
    model = _read_json(case_dir / "model.json") if (case_dir / "model.json").is_file() else {}
    if not isinstance(model, dict):
        model = {}
    if predictor is None:
        return model
    return {
        "model_version": getattr(predictor, "model_version", None) or model.get("model_version"),
        "checkpoint_sha256": getattr(predictor, "checkpoint_sha256", None) or model.get("checkpoint_sha256"),
        "classification_threshold": getattr(predictor, "classification_threshold", None)
        if getattr(predictor, "classification_threshold", None) is not None
        else model.get("classification_threshold"),
    }


def _public_authorization(record: dict[str, Any]) -> dict[str, Any]:
    hidden = {"password", "secret", "token", "api_key", "credential"}
    published = {key: value for key, value in record.items() if key not in hidden}
    accounts = []
    for account in published.get("test_accounts") or []:
        if isinstance(account, dict):
            accounts.append({key: value for key, value in account.items() if key not in hidden})
    published["test_accounts"] = accounts
    return published


def _accept_dast(path: Path, authorization: dict[str, Any], *, phase: str) -> dict[str, Any]:
    if not path.is_file():
        return {"status": "not_run", "phase": phase, "findings": [], "reason": f"{path.name} was not supplied"}
    payload = _read_json(path)
    if not isinstance(payload, dict):
        return {"status": "rejected", "phase": phase, "findings": [], "errors": ["DAST evidence must be a JSON object"]}
    errors: list[str] = []
    if phase == "active":
        if payload.get("approved_for_active") is not True:
            errors.append("active scanning requires a recorded approval flag")
        if payload.get("intensity") != "low":
            errors.append("active scanning must stay at low intensity")
        budget = payload.get("request_budget")
        if not isinstance(budget, int) or budget < 1 or budget > int(authorization["max_requests"]):
            errors.append("active request_budget must be within the authorized maximum")
    findings = payload.get("findings") if isinstance(payload.get("findings"), list) else []
    accepted = []
    for finding in findings:
        if not isinstance(finding, dict):
            errors.append("a DAST finding is not an object")
            continue
        if finding.get("destructive") is True or finding.get("category") in {"data_destruction", "payment", "outbound_email", "outbound_sms", "production_database"}:
            errors.append(f"{finding.get('finding_id') or 'finding'} requests a disallowed operation")
            continue
        reasons = _target_errors(finding, authorization)
        if reasons:
            errors.append(f"{finding.get('finding_id') or finding.get('url')}: {'; '.join(reasons)}")
            continue
        accepted.append({**finding, "phase": phase, "application": authorization["application_name"]})
    spent = _request_spend(payload, accepted)
    if spent > int(authorization["max_requests"]):
        errors.append(f"recorded requests {spent} exceed the authorized budget {authorization['max_requests']}")
    status = "rejected" if errors else "accepted"
    return {
        "status": status,
        "phase": phase,
        "tool": payload.get("tool"),
        "tool_version": payload.get("tool_version"),
        "findings": [] if errors else accepted,
        "errors": errors,
    }


def _accept_static(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"status": "not_run", "findings": [], "reason": "static_analysis.json was not supplied"}
    payload = _read_json(path)
    if isinstance(payload, dict) and payload.get("status") is not None and payload["status"] not in ("recorded", "accepted"):
        return {
            "status": "rejected", "findings": [], "tool": payload.get("tool"),
            "errors": ["The static analyzer did not report a complete run."],
        }
    findings = payload.get("findings") if isinstance(payload, dict) else None
    if not isinstance(findings, list):
        return {"status": "rejected", "findings": [], "errors": ["static analysis findings must be a list"]}
    required = ("finding_id", "rule_id", "repository", "commit", "path", "start_line", "end_line", "snippet")
    accepted = []
    errors = []
    for finding in findings:
        if not isinstance(finding, dict):
            errors.append("A static finding is not an object.")
            continue
        missing = [key for key in required if finding.get(key) in (None, "")]
        if missing:
            errors.append(f"{finding.get('finding_id') or 'static finding'} is missing {', '.join(missing)}")
            continue
        accepted.append(finding)
    if errors:
        return {"status": "rejected", "findings": [], "tool": payload.get("tool"), "errors": errors}
    return {
        "status": "accepted",
        "tool": payload.get("tool"),
        "tool_version": payload.get("tool_version"),
        "commit": payload.get("commit"),
        "findings": accepted,
    }


def _request_spend(payload: dict[str, Any], accepted: list[dict[str, Any]]) -> int:
    recorded = payload.get("requests")
    if isinstance(recorded, list) and recorded:
        total = 0
        for item in recorded:
            if isinstance(item, dict):
                total += int(item.get("request_count") or 1)
        return total
    return len(accepted)


def _target_errors(finding: dict[str, Any], authorization: dict[str, Any]) -> list[str]:
    from src.pilot.scope import check_target

    return check_target(str(finding.get("url") or ""), str(finding.get("method") or ""), authorization)


def _acceptance(inventory, passive, active, findings, ai, predictions) -> list[dict[str, str]]:
    confirmed = [item for item in findings if item.get("published_as_confirmed")]
    critical_unreviewed = [
        item
        for item in findings
        if (item.get("static") or {}).get("severity") == "critical" and item.get("manual_status") == "not_tested"
    ]
    ai_only_confirmed = [
        item for item in findings if item.get("published_as_confirmed") and not item.get("dast") and not item.get("static")
    ]
    return [
        _check("authorized_scope", inventory["refused_count"] >= 0 and not _accepted_out_of_scope(passive, active), "Refused targets stayed out of the result sets."),
        _check("no_destructive_operations", passive.get("status") != "rejected" and active.get("status") != "rejected", "Destructive or unapproved active evidence was not accepted."),
        _check("critical_findings_reviewed", not critical_unreviewed, "Critical static findings have a manual review or none were imported."),
        _check("confirmed_findings_have_evidence", all(item.get("review", {}).get("evidence_ref") for item in confirmed), "Every published confirmation cites reviewer evidence."),
        _check("ai_metrics_use_adjudication", ai.get("threshold_adjusted") is False, "The threshold was not fit on pilot findings."),
        _check(
            "languages_reported_separately",
            ai.get("status") != "computed" or bool(ai.get("by_language")),
            "Language breakdown is present when adjudicated scores exist.",
        ),
        _check("model_identity_recorded", bool(predictions.get("checkpoint_sha256")) or predictions["summary"]["scored"] == 0, "Scored predictions retain the checkpoint hash."),
        _check("no_ai_only_confirmation", not ai_only_confirmed, "No AI-only finding was published as confirmed."),
    ]


def _accepted_out_of_scope(passive: dict[str, Any], active: dict[str, Any]) -> bool:
    return passive.get("status") == "rejected" or active.get("status") == "rejected"


def _check(name: str, passed: bool, detail: str) -> dict[str, str]:
    return {"name": name, "status": "pass" if passed else "fail", "detail": detail}


def _summary(inventory: dict[str, Any], findings: list[dict[str, Any]], ai: dict[str, Any]) -> str:
    confirmed = sum(1 for item in findings if item.get("published_as_confirmed"))
    if ai.get("status") == "computed":
        measured = f"Adjudicated source snippets: {ai['samples']}."
    else:
        measured = "Adjudicated model metrics were not computed."
    return (
        f"In-scope endpoints recorded: {inventory['in_scope_count']}. "
        f"Targets refused: {inventory['refused_count']}. "
        f"Published confirmed findings: {confirmed}. {measured}"
    )


def _read_json(path: Path) -> Any:
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _read_list(path: Path) -> list[dict[str, Any]]:
    payload = _read_json(path)
    if payload is None:
        return []
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict) and isinstance(payload.get("items"), list):
        return payload["items"]
    return []
