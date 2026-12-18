"""Phase 8.25 — Evidence Normalization → Unified Finding Schema."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from research.autonomous_execution_v1.events import utc_now


def normalize_execution_to_findings(execution: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert heterogeneous tool outputs / hints into unified finding rows."""
    rows: list[dict[str, Any]] = []
    tool_id = execution.get("tool_id") or "unknown"
    obs = execution.get("observation_id")
    sha = execution.get("artifact_sha256")
    ts = execution.get("finished_at") or utc_now()
    for hint in execution.get("findings_hint") or []:
        fid = f"ufind_{uuid4().hex[:12]}"
        rows.append(
            {
                "schema_version": "websec_unified_finding_v1.0.0",
                "finding_id": fid,
                "tool_name": tool_id,
                "tool_id": tool_id,
                "target": hint.get("url")
                or hint.get("target")
                or (execution.get("arguments") or {}).get("target_url")
                or (execution.get("arguments") or {}).get("target"),
                "endpoint": hint.get("url") or hint.get("endpoint"),
                "detection_type": hint.get("type") or hint.get("name") or "unspecified",
                "severity": str(hint.get("severity") or "info").lower(),
                "raw_evidence_reference": sha,
                "observation_reference": obs,
                "execution_id": execution.get("execution_id"),
                "timestamp": ts,
                "confidence": "low" if execution.get("is_simulation") else "medium",
                "verification_status": "SCANNER_REPORTED",
                "is_simulation": bool(execution.get("is_simulation")),
                "title": hint.get("name") or hint.get("id") or hint.get("type") or tool_id,
                "details": hint,
            }
        )
    if not rows and execution.get("ok"):
        # Always keep a provenance stub for empty-output tools
        rows.append(
            {
                "schema_version": "websec_unified_finding_v1.0.0",
                "finding_id": f"ufind_{uuid4().hex[:12]}",
                "tool_name": tool_id,
                "tool_id": tool_id,
                "target": (execution.get("arguments") or {}).get("target_url"),
                "endpoint": None,
                "detection_type": "execution_record",
                "severity": "info",
                "raw_evidence_reference": sha,
                "observation_reference": obs,
                "execution_id": execution.get("execution_id"),
                "timestamp": ts,
                "confidence": "low",
                "verification_status": "SCANNER_REPORTED",
                "is_simulation": bool(execution.get("is_simulation")),
                "title": f"{tool_id} execution record",
                "details": {},
            }
        )
    return rows


def normalize_ooda_evidence(ooda_run: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for ex in ooda_run.get("executions") or []:
        findings.extend(normalize_execution_to_findings(ex))
    return {
        "schema_version": "websec_phase8_25_normalized_findings_v1.0.0",
        "n_findings": len(findings),
        "findings": findings,
        "created_at": utc_now(),
    }
