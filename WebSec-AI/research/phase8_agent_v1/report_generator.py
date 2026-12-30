"""Phase 8.29 — AI Security Report Generator (evidence-referenced claims)."""

from __future__ import annotations

from typing import Any

from research.autonomous_execution_v1.events import utc_now


def generate_security_report(
    *,
    objective: str,
    auth: dict[str, Any],
    ooda: dict[str, Any],
    normalized: dict[str, Any],
    verification: dict[str, Any],
    graph: dict[str, Any],
    threat_intel: dict[str, Any],
) -> dict[str, Any]:
    findings = verification.get("findings") or []
    claim_index = []
    for f in findings:
        claim_index.append(
            {
                "finding_id": f.get("finding_id"),
                "claim": f.get("title"),
                "verification_status": f.get("verification_status"),
                "evidence_refs": {
                    "observation": f.get("observation_reference"),
                    "artifact_sha256": f.get("raw_evidence_reference"),
                    "execution_id": f.get("execution_id"),
                },
            }
        )

    tools_used = sorted({e.get("tool_id") for e in (ooda.get("executions") or []) if e.get("tool_id")})

    report = {
        "schema_version": "websec_phase8_29_security_report_v1.0.0",
        "generated_at": utc_now(),
        "1_executive_summary": {
            "objective": objective,
            "n_findings": len(findings),
            "n_human_queue": verification.get("n_human_queue"),
            "n_corroborated": verification.get("n_corroborated"),
            "mode": "DRY_RUN" if ooda.get("dry_run", True) else "LIVE",
            "confirmed_vulnerabilities": 0,
            "note": "No finding is HUMAN_CONFIRMED by this generator.",
        },
        "2_assessment_scope": {
            "target_url": auth.get("target_url"),
            "operator_id": auth.get("operator_id"),
            "authorization_id": auth.get("authorization_id"),
            "approved_tool_ids": auth.get("approved_tool_ids"),
            "allow_real_scanner_execution": auth.get("allow_real_scanner_execution"),
        },
        "3_methodology": {
            "loop": "OODA Observe→Orient→Decide→Act→Replan",
            "verification": "evidence-gated; model text not confirmation",
            "threat_intel": "offline catalog only; no auto-CVE",
        },
        "4_tools_used": tools_used,
        "5_findings": findings,
        "6_severity_summary": _severity_summary(findings),
        "7_evidence": [
            {
                "execution_id": e.get("execution_id"),
                "tool_id": e.get("tool_id"),
                "observation_id": e.get("observation_id"),
                "artifact_sha256": e.get("artifact_sha256"),
                "is_simulation": e.get("is_simulation"),
            }
            for e in (ooda.get("executions") or [])
        ],
        "8_verification_status": {
            "n_verified_rows": verification.get("n_verified_rows"),
            "n_duplicates": verification.get("n_duplicates"),
            "n_rejected_unsupported": verification.get("n_rejected_unsupported"),
            "human_review_queue": verification.get("human_review_queue"),
            "auto_human_confirmed": False,
        },
        "9_risk_explanation": {
            "cross_domain_correlations": graph.get("n_correlations"),
            "domain_counts": graph.get("domain_counts"),
            "threat_intel_mapped": threat_intel.get("n_mapped"),
        },
        "10_remediation_recommendations": _remediations(findings),
        "11_limitations": [
            "DRY_RUN simulations are not live scanner evidence",
            "Human confirmation remains human-only",
            "Threat intel mappings are offline heuristics without live NVD/KEV",
            "Strategy B experimental candidates are out of scope for this report",
        ],
        "12_claim_evidence_index": claim_index,
    }
    return report


def _severity_summary(findings: list[dict[str, Any]]) -> dict[str, int]:
    out: dict[str, int] = {}
    for f in findings:
        sev = str(f.get("severity") or "info").lower()
        out[sev] = out.get(sev, 0) + 1
    return out


def _remediations(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    recs = []
    for f in findings:
        if f.get("detection_type") == "code_weakness":
            recs.append(
                {
                    "finding_id": f.get("finding_id"),
                    "recommendation": (f.get("details") or {}).get("fix"),
                    "evidence_ref": f.get("raw_evidence_reference"),
                    "source": "AI suggestion, not checked",
                }
            )
        elif f.get("detection_type") in {"web_alert", "Missing Security Header"} or "header" in str(
            f.get("title") or ""
        ).lower():
            recs.append(
                {
                    "finding_id": f.get("finding_id"),
                    "recommendation": "Review and set security headers on the web application.",
                    "evidence_ref": f.get("raw_evidence_reference"),
                }
            )
        elif f.get("detection_type") == "open_port":
            recs.append(
                {
                    "finding_id": f.get("finding_id"),
                    "recommendation": "Confirm exposed services are required and firewalled appropriately.",
                    "evidence_ref": f.get("raw_evidence_reference"),
                }
            )
    return recs
