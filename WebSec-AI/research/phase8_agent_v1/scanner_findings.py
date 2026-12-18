"""Extract SCANNER_REPORTED findings hints from LIVE tool stdout.

Never marks CONFIRMED. Reuses Phase 9.4 parsers.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from research.phase8_agent_v1.live_evidence_pipeline import (
    _parse_nmap_alerts,
    _parse_nuclei_alerts,
    _parse_zap_alerts,
)


def extract_findings_hints(
    tool_id: str,
    stdout: str,
    *,
    execution: dict[str, Any] | None = None,
    zap_report_dirs: list[Path] | None = None,
) -> list[dict[str, Any]]:
    """Return findings_hint rows suitable for evidence_normalize."""
    execution = dict(execution or {})
    execution.setdefault("tool_id", tool_id)
    alerts: list[dict[str, Any]] = []

    if tool_id == "nmap_scan":
        alerts = _parse_nmap_alerts(stdout or "", execution)
    elif tool_id == "nuclei_scan":
        alerts = _parse_nuclei_alerts(stdout or "", execution)
    elif tool_id == "zap_passive_or_active":
        # Prefer explicit report dirs (current run), then fall back to Phase 9.3 path
        for d in zap_report_dirs or []:
            if not d:
                continue
            alerts = _parse_zap_alerts(d, stdout or "", execution)
            if alerts:
                break
        if not alerts:
            from research.autonomous_execution_v1.policy import LAB_TARGET

            default_pilot = (
                Path(__file__).resolve().parents[2]
                / "datasets"
                / "reports"
                / "phase8"
                / "task_9_3_live_pilot"
            )
            alerts = _parse_zap_alerts(default_pilot, stdout or "", execution)
            if not alerts and (stdout or "").strip():
                alerts = [
                    {
                        "source": "zap_passive",
                        "type": "web_alert",
                        "scanner_alert_id": "zap:passive:ran",
                        "alert": "ZAP passive scan completed (no structured alerts parsed)",
                        "url": LAB_TARGET,
                        "confirmation": "SCANNER_REPORTED_NOT_CONFIRMED",
                    }
                ]
    else:
        return []

    hints: list[dict[str, Any]] = []
    for a in alerts:
        sev = str(a.get("severity") or a.get("risk") or "info").lower()
        if "high" in sev:
            severity = "high"
        elif "medium" in sev or "med" in sev:
            severity = "medium"
        elif "low" in sev:
            severity = "low"
        else:
            severity = "info"
        hints.append(
            {
                "type": a.get("type") or "scanner_alert",
                "name": a.get("name") or a.get("alert") or a.get("template_id") or a.get("type"),
                "severity": severity,
                "url": a.get("url") or a.get("matched_at") or a.get("host"),
                "target": a.get("matched_at") or a.get("url") or a.get("host"),
                "port": a.get("port"),
                "scanner_alert_id": a.get("scanner_alert_id"),
                "confirmation": "SCANNER_REPORTED_NOT_CONFIRMED",
                "details": a,
            }
        )
    return hints
