"""Small, read-only projections for the dashboard; no target or model execution."""

from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
import math
import re
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response

from src.paths import REPORTS_DIR
from src.web.auth import Principal, require_capability
from src.web.passive_api import _db_errors, _store

router = APIRouter(prefix="/dashboard", tags=["dashboard"])
Read = Annotated[Principal, Depends(require_capability("read"))]
AssessRead = Annotated[Principal, Depends(require_capability("assess_read"))]

SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational", "Unknown")
TYPES = {
    89: "SQL Injection", 79: "Cross-Site Scripting", 78: "Command Injection",
    77: "Command Injection", 22: "Path Traversal", 23: "Path Traversal",
    36: "Path Traversal", 639: "Insecure Direct Object Reference",
}
LANGUAGES = {"php": "PHP", "py": "Python", "java": "Java", "js": "JavaScript",
             "jsx": "JavaScript", "mjs": "JavaScript", "cjs": "JavaScript"}
METRICS = ("precision", "recall", "f1", "macro_f1", "false_positive_rate")


def _object(value):
    return value if isinstance(value, dict) else {}


def _label(value, limit=240):
    return value.strip()[:limit] if isinstance(value, str) and value.strip() else None


def _records(value):
    return (item for item in value if isinstance(item, dict)) if isinstance(value, list) else ()


def _record(kind, finding, evidence, binding, job_id, finding_index):
    path = _label(evidence.get("path"))
    severity = str(evidence.get("severity") or finding.get("severity") or "").lower()
    severity = {"info": "informational", "warning": "medium", "error": "high"}.get(severity, severity).title()
    cwe = evidence.get("cwe") or finding.get("cwe")
    match = re.fullmatch(r"(?:CWE-)?([1-9]\d{0,5})", str(cwe), re.I)
    review = _object(finding.get("review"))
    decision = review.get("manual_status") if review.get("evidence_ref") else None
    status = _label(finding.get("status"), 48) or "needs_validation"
    if status in {"confirmed", "false_positive"} and not decision:
        status = "needs_validation"
    line = evidence.get("start_line")
    risk = _object(finding.get("risk")).get("score")
    return {
        "job_id": job_id, "finding_index": finding_index,
        "title": _label(finding.get("title")) or "Untitled observation",
        "repository": _label(evidence.get("repository")) or _label(binding.get("repository")),
        "severity": severity if severity in SEVERITIES else "Unknown",
        "type": TYPES.get(int(match[1]), "Other findings") if match else "Other findings",
        "cwe": f"CWE-{match[1]}" if match else None,
        "language": LANGUAGES.get(path.rsplit(".", 1)[-1].lower(), "Other") if path else "Unknown",
        "path": path, "line": line if type(line) is int and line > 0 else None,
        "risk": risk if type(risk) in (float, int) and 0 <= risk <= 10 else None,
        "status": decision or status,
        "suspected": kind == "alerts" and evidence.get("confidence") == "false_positive",
        "reviewed": decision is not None, "false_positive": decision == "false_positive",
    }


def assessment_dashboard(db):
    types, severities, languages = Counter(), Counter(), Counter()
    repositories = defaultdict(Counter)
    readings = Counter()
    issues, by_job, published, latest_analysis = [], {}, [], None
    with db.dashboard_snapshot() as (counts, recent, reports):
        for row in reports:
            try:
                result = _object(json.loads(row["result_json"])) if row["result_json"] else {}
            except (ValueError, RecursionError):
                result = {}
            if not isinstance(result.get("findings"), list):
                readings["unavailable"] += 1
                continue
            readings["reports"] += 1
            binding = _object(result.get("source_binding"))
            repo = _label(binding.get("repository"))
            if repo:
                repositories[repo]
            indexes = {key: {o["id"]: o for o in _records(result.get(key))
                             if isinstance(o.get("id"), str)}
                       for key in ("static", "alerts")}
            for item in indexes["static"].values():
                if name := _label(item.get("repository")):
                    repositories[name]
            if not repo:
                names = {_label(item.get("repository")) for item in indexes["static"].values()} - {None}
                if len(names) == 1:
                    repo = next(iter(names))
            model = _object(result.get("model"))
            if row["finished_at"] is not None and any(
                item.get("status") == "scored" for item in _records(result.get("predictions"))
            ) and (latest_analysis is None or row["finished_at"] > latest_analysis["at"]):
                latest_analysis = {"at": row["finished_at"], "version": _label(model.get("model_version")),
                                   "job_id": row["job_id"]}
            findings = [(index, item) for index, item in enumerate(result["findings"]) if isinstance(item, dict)]
            by_job[row["job_id"]] = (repo, len(findings))
            began, ended = row["started_at"], row["finished_at"]
            published.append({"job_id": row["job_id"], "repository": repo, "status": "succeeded",
                              "at": datetime.fromtimestamp(row["created_at"], timezone.utc).isoformat(),
                              "findings": len(findings),
                              "duration_seconds": round(ended - began)
                              if began is not None and ended is not None and ended >= began else None})
            for index, finding in findings:
                obs = finding.get("observation_id")
                kind = "static" if isinstance(obs, str) and obs in indexes["static"] else "alerts"
                evidence = indexes[kind].get(obs, {}) if isinstance(obs, str) else {}
                record = _record(kind, finding, evidence, binding, row["job_id"], index)
                types[record["type"]] += 1
                severities[record["severity"]] += 1
                languages[record["language"]] += 1
                if record["repository"]:
                    repositories[record["repository"]][record["severity"]] += 1
                readings["awaiting"] += record["status"] in {"needs_validation", "not_tested", "pending_review"}
                readings["suspected"] += record["suspected"] and not record["reviewed"]
                readings["reviewed"] += record["reviewed"]
                readings["false_positive"] += record["false_positive"]
                issues.append(record)
                # Bound materialized issue rows even when the reports contain many findings.
                if len(issues) >= 200:
                    issues = sorted(issues, key=_issue_order)[:100]

    activity = []
    for row in recent:
        repo, total = by_job.get(row["job_id"], (None, None))
        started, finished = row["started_at"], row["finished_at"]
        duration = (datetime.fromisoformat(finished) - datetime.fromisoformat(started)).total_seconds() if started and finished else None
        activity.append({"job_id": row["job_id"], "repository": repo, "status": row["status"],
                         "at": row["created_at"], "findings": total,
                         "duration_seconds": round(duration) if duration is not None and duration >= 0 else None})
    return {
        "scans": counts, "reports_included": readings["reports"], "reports_unavailable": readings["unavailable"],
        "findings": {"total": sum(severities.values()), "awaiting_review": readings["awaiting"],
                     "suspected_false_positive": readings["suspected"], "reviewed": readings["reviewed"],
                     "confirmed_false_positive": readings["false_positive"]},
        "charts": {"type": dict(types), "severity": dict(severities), "language": dict(languages)},
        "repositories": [{"name": name, "severity": dict(values), "total": sum(values.values())}
                         for name, values in sorted(repositories.items(), key=lambda p: (-sum(p[1].values()), p[0]))[:100]],
        "repository_count": len(repositories), "issues": sorted(issues, key=_issue_order)[:100],
        "activity": activity, "reports": published, "latest_analysis": latest_analysis,
    }


def _issue_order(row):
    return SEVERITIES.index(row["severity"]), -(row["risk"] if row["risk"] is not None else -1), row["title"].casefold()


def _read(report):
    try:
        return _object(json.loads((REPORTS_DIR / report).read_bytes()))
    except FileNotFoundError:
        return {}


def _metrics(values):
    values = _object(values)
    out = {k: v for k in METRICS if type(v := values.get(k)) in (int, float) and math.isfinite(v) and 0 <= v <= 1}
    if "false_positive_rate" not in out:
        fp, tn = values.get("false_positive"), values.get("true_negative")
        if type(fp) is int and type(tn) is int and min(fp, tn) >= 0 and fp + tn:
            out["false_positive_rate"] = fp / (fp + tn)
    return out


@router.get("/assessments")
def assessment_summary(_principal: AssessRead, response: Response):
    response.headers["Cache-Control"] = "no-store"
    with _db_errors():
        return assessment_dashboard(_store())


@router.get("/model")
def model_summary(_principal: Read, request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    summary = _read("training_summary.json")
    selected = next((r for r in _records(summary.get("history")) if r.get("kind") == "epoch"
                     and r.get("epoch") == summary.get("best_epoch")), {})
    evaluation = _read("evaluation_results.json")
    protocol = _object(_object(evaluation.get("protocols")).get("in_domain"))
    archived = _object(protocol.get("codebert_finetuned"))
    version = _label(_object(evaluation.get("classification_threshold")).get("model_version"))
    registry = _read("codebert_v22/model_registry.json")
    binding = _object(registry.get("binding"))
    try:
        raw = (REPORTS_DIR / "codebert_v22/calibration.json").read_bytes() if binding else b""
    except FileNotFoundError:
        raw = b""
    calibration = _object(json.loads(raw)) if raw else {}
    bound = bool(calibration and calibration.get("binding") == binding and
                 registry.get("calibration_file_sha256") == hashlib.sha256(raw).hexdigest())
    calibrated = _object(_object(calibration.get("raw")).get("operating_points")).get("f1") if bound else None
    digest = _label(binding.get("checkpoint_sha256"))
    registered = bool(digest and re.fullmatch(r"[a-f0-9]{64}", digest))
    research_page = (
        _principal.via != "open" and _principal.role in {"researcher", "admin"}
        and any(getattr(route, "path", "") == "/research/codebert-v22" for route in request.app.routes)
    )
    return {
        "latest_version": _label(binding.get("model_version")) or _label(summary.get("job_id")) or version,
        "status": "Research only" if binding else "Evaluation recorded" if evaluation else "Not evaluated",
        "registry": {"checkpoint_sha256": digest, "model_version": _label(binding.get("model_version")),
                     "policy": _label(binding.get("policy")), "production_eligible": False,
                     "research_page": research_page} if registered else None,
        "results": {
            "validation": {"title": "Training validation", "version": _label(summary.get("job_id")),
                           "at": summary.get("finished_at") or summary.get("timestamp"),
                           "metrics": _metrics(selected.get("validation")),
                           "note": "The selected epoch of the recorded training job."},
            "calibration": {"title": "Development calibration", "version": _label(binding.get("model_version")),
                            "at": binding.get("calibration_timestamp") if bound else None, "metrics": _metrics(calibrated),
                            "note": "Threshold fitted on development data; not a test result."},
            "held_out": {"title": "Archived in-domain test", "version": version, "at": evaluation.get("evaluated_at"),
                         "metrics": _metrics(archived.get("overall") or archived.get("metrics") or archived),
                         "note": "Historical checkpoint; not a V2.2 result."},
            "independent": {"title": "Independent repository test", "version": _label(binding.get("model_version")),
                            "metrics": {}, "note": "Awaiting a fresh, reviewed repository holdout."
                            if registry.get("independent_evaluation") == "BLOCKED" else "No independent result recorded."},
        },
    }
