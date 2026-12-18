"""Read the latest recorded pilot artifacts and local tool availability."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.config import load_config
from src.paths import REPORTS_DIR, ROOT
from src.pilot.model_predictor import ModelUnavailable, preflight_checkpoint
from src.pilot.static_analysis.codeql import codeql_status
from src.pilot.static_analysis.semgrep import semgrep_status
from src.pilot.zap import zap_status


def pilot_status(report_dir: Path | None = None) -> dict[str, Any]:
    latest = Path(report_dir) if report_dir else REPORTS_DIR / "pilot" / "latest"
    output_dir = ROOT / (load_config().get("training") or {}).get("output_dir", "models/finetuned/_retired_codebert_vuln")
    checkpoint = output_dir / "best.pt"
    tools = {
        "semgrep": semgrep_status(),
        "codeql": codeql_status(),
        "zap": zap_status(),
        "model": _model_status(checkpoint),
    }
    phases = _read(latest / "phases.json").get("phases")
    if not isinstance(phases, list) or not phases:
        return {
            "status": "not_run", "tools": tools, "phases": [], "endpoints": [], "findings": [],
            "metrics": None, "prediction_summary": None, "application": None,
        }
    inventory = _read(latest / "endpoint_inventory.json")
    predictions = _read(latest / "websec_ai_predictions.json")
    return {
        "status": "recorded",
        "tools": tools,
        "phases": phases,
        "application": inventory.get("application"),
        "endpoints": inventory.get("endpoints") or [],
        "findings": _read(latest / "correlated_findings.json").get("findings") or [],
        "metrics": _read(latest / "pilot_metrics.json"),
        "prediction_summary": predictions.get("summary"),
        "decision": _read(latest / "acceptance.json").get("decision"),
    }


def _model_status(checkpoint: Path) -> dict[str, Any]:
    present = checkpoint.is_file()
    result: dict[str, Any] = {"tool": "binary_classifier_retired", "checkpoint_present": present}
    if not present:
        return {**result, "status": "unavailable", "message": "Fine-tuned checkpoint weights are missing."}
    try:
        _, _, _, threshold = preflight_checkpoint(str(checkpoint))
    except ModelUnavailable as exc:
        return {**result, "status": "blocked", "message": f"Scoring blocked: {exc}"}
    return {
        **result, "status": "binding_verified",
        "message": f"Threshold {threshold:g} matches the checkpoint. Weights are verified when scoring runs.",
    }


def _read(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeError):
        return {}
    return payload if isinstance(payload, dict) else {}
