"""Normalize scanner candidates without overwriting originals."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any


def _slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")
    return s[:80] or "unknown"


# Maps ZAP alert names / nuclei templates to normalized categories.
ZAP_CATEGORY = {
    "Absence of Anti-CSRF Tokens": ("csrf_protection", "missing_csrf_token"),
    "CSP: Failure to Define Directive with No Fallback": (
        "content_security_policy",
        "csp_directive_no_fallback",
    ),
    "Content Security Policy (CSP) Header Not Set": (
        "content_security_policy",
        "csp_header_missing",
    ),
    "Missing Anti-clickjacking Header": ("clickjacking_protection", "x_frame_options_missing"),
    "Sub Resource Integrity Attribute Missing": ("subresource_integrity", "sri_missing"),
    "Cookie No HttpOnly Flag": ("cookie_security", "cookie_httponly_missing"),
    "Cookie without SameSite Attribute": ("cookie_security", "cookie_samesite_missing"),
    "Server Leaks Information via \"X-Powered-By\" HTTP Response Header Field(s)": (
        "information_disclosure",
        "x_powered_by_header",
    ),
    "X-Content-Type-Options Header Missing": (
        "security_headers",
        "x_content_type_options_missing",
    ),
    "Authentication Request Identified": ("session_auth_info", "auth_request_identified"),
    "Information Disclosure - Sensitive Information in URL": (
        "information_disclosure",
        "sensitive_info_in_url",
    ),
    "Session Management Response Identified": (
        "session_auth_info",
        "session_management_identified",
    ),
    "User Controllable HTML Element Attribute (Potential XSS)": (
        "xss_potential",
        "user_controllable_html_attribute",
    ),
}

NUCLEI_CATEGORY = {
    "cookies-without-secure": ("cookie_security", "cookie_secure_missing"),
    "cookies-without-httponly": ("cookie_security", "cookie_httponly_missing"),
    "missing-cookie-samesite-strict": ("cookie_security", "cookie_samesite_strict_missing"),
    "missing-sri": ("subresource_integrity", "sri_missing"),
    "http-missing-security-headers": ("security_headers", "security_header_missing"),
}

NUCLEI_MATCHER_TITLE = {
    "content-security-policy": ("content_security_policy", "csp_header_missing"),
    "x-frame-options": ("clickjacking_protection", "x_frame_options_missing"),
    "x-content-type-options": ("security_headers", "x_content_type_options_missing"),
    "strict-transport-security": ("security_headers", "hsts_header_missing"),
    "referrer-policy": ("security_headers", "referrer_policy_missing"),
    "permissions-policy": ("security_headers", "permissions_policy_missing"),
    "cross-origin-embedder-policy": ("security_headers", "coop_coep_corp_missing"),
    "cross-origin-opener-policy": ("security_headers", "coop_coep_corp_missing"),
    "cross-origin-resource-policy": ("security_headers", "coop_coep_corp_missing"),
    "x-permitted-cross-domain-policies": ("security_headers", "x_permitted_cross_domain_missing"),
}


def load_zap_alerts(pilot_dir: Path) -> list[dict[str, Any]]:
    path = pilot_dir / "raw" / "zap_passive_report.json"
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            instances = alert.get("instances") or []
            first_uri = instances[0].get("uri") if instances else site.get("@name")
            out.append(
                {
                    "name": alert.get("name"),
                    "pluginid": str(alert.get("pluginid") or ""),
                    "riskdesc": alert.get("riskdesc") or alert.get("risk"),
                    "confidence": alert.get("confidence"),
                    "count": alert.get("count"),
                    "instances": instances,
                    "first_uri": first_uri,
                    "desc": alert.get("desc"),
                    "solution": alert.get("solution"),
                    "evidence_samples": [
                        {
                            "uri": inst.get("uri"),
                            "method": inst.get("method"),
                            "param": inst.get("param"),
                            "evidence": (inst.get("evidence") or "")[:500],
                        }
                        for inst in instances[:5]
                    ],
                }
            )
    return out


def load_nuclei_rows(pilot_dir: Path) -> list[dict[str, Any]]:
    path = pilot_dir / "raw" / "nuclei_findings.jsonl"
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        o = json.loads(line)
        info = o.get("info") if isinstance(o.get("info"), dict) else {}
        rows.append(
            {
                "template_id": o.get("template-id") or o.get("template_id"),
                "matcher_name": o.get("matcher-name") or o.get("matcher_name"),
                "matched_at": o.get("matched-at") or o.get("matched_at"),
                "host": o.get("host"),
                "url": o.get("url"),
                "ip": o.get("ip"),
                "type": o.get("type"),
                "timestamp": o.get("timestamp"),
                "severity": info.get("severity") or o.get("severity"),
                "name": info.get("name"),
                "has_request": bool(o.get("request")),
                "has_response": bool(o.get("response")),
            }
        )
    return rows


def _match_zap(candidate: dict[str, Any], zap_alerts: list[dict[str, Any]]) -> dict[str, Any] | None:
    alert = candidate.get("alert")
    for z in zap_alerts:
        if z.get("name") == alert:
            return z
    return None


def _assign_nuclei_raw(
    candidates: list[dict[str, Any]], nuclei_rows: list[dict[str, Any]]
) -> list[dict[str, Any] | None]:
    """
    Attach distinct raw nuclei rows to nuclei candidates in order.
    Candidate list may contain duplicates / inflation; unused candidates get None.
    """
    remaining = list(nuclei_rows)
    assigned: list[dict[str, Any] | None] = []
    for c in candidates:
        if c.get("scanner_source") != "nuclei_scan":
            assigned.append(None)
            continue
        tid = c.get("template_id")
        hit = None
        for i, row in enumerate(remaining):
            if row.get("template_id") == tid:
                hit = remaining.pop(i)
                break
        assigned.append(hit)
    return assigned


def normalize_candidates(
    candidates: list[dict[str, Any]],
    *,
    pilot_dir: Path,
    dataset_version: str = "finding_analysis_v1.0.0",
) -> dict[str, Any]:
    zap_alerts = load_zap_alerts(pilot_dir)
    nuclei_rows = load_nuclei_rows(pilot_dir)
    nuclei_assign = _assign_nuclei_raw(candidates, nuclei_rows)

    normalized = []
    for idx, c in enumerate(candidates):
        original = dict(c)  # preserve untouched copy
        scanner = c.get("scanner_source")
        norm_cat = "unclassified"
        norm_title = c.get("alert") or c.get("template_id") or c.get("finding_id")
        norm_endpoint = c.get("asset")
        evidence_type = "scanner_alert"
        rule_id = None
        matcher = None
        severity = c.get("risk")
        confidence = None
        timestamp = None
        rationale = "fallback_identity_normalization"

        if scanner == "zap_passive_or_active":
            z = _match_zap(c, zap_alerts)
            alert = c.get("alert") or ""
            if alert in ZAP_CATEGORY:
                norm_cat, slug = ZAP_CATEGORY[alert]
                norm_title = alert
                rationale = f"mapped_zap_alert_to_{slug}"
            else:
                norm_cat = "web_alert"
                rationale = "unmapped_zap_alert_preserved"
            evidence_type = "zap_passive_alert"
            if z:
                rule_id = z.get("pluginid")
                confidence = z.get("confidence")
                severity = z.get("riskdesc") or severity
                norm_endpoint = z.get("first_uri") or norm_endpoint
                evidence_type = "zap_passive_alert_with_instances"

        elif scanner == "nuclei_scan":
            tid = c.get("template_id") or ""
            raw = nuclei_assign[idx]
            matcher = (raw or {}).get("matcher_name")
            if matcher and matcher in NUCLEI_MATCHER_TITLE:
                norm_cat, slug = NUCLEI_MATCHER_TITLE[matcher]
                norm_title = f"Missing security header: {matcher}"
                rationale = f"mapped_nuclei_matcher_{slug}"
            elif tid in NUCLEI_CATEGORY:
                norm_cat, slug = NUCLEI_CATEGORY[tid]
                norm_title = (raw or {}).get("name") or tid
                rationale = f"mapped_nuclei_template_{slug}"
            else:
                norm_cat = "template_match"
                rationale = "unmapped_nuclei_template_preserved"
            evidence_type = "nuclei_template_match"
            rule_id = tid
            if raw:
                severity = raw.get("severity") or severity
                timestamp = raw.get("timestamp")
                norm_endpoint = raw.get("url") or raw.get("matched_at") or norm_endpoint
                if raw.get("has_response"):
                    evidence_type = "nuclei_template_match_with_response"

        asset = c.get("asset") or "http://127.0.0.1:3000"
        nid = f"nf_{idx:03d}_{_slug(str(c.get('finding_id') or idx))}"
        if scanner == "nuclei_scan" and matcher:
            nid = f"nf_{idx:03d}_{_slug(str(rule_id))}_{_slug(str(matcher))}"

        normalized.append(
            {
                "normalized_finding_id": nid,
                "dataset_version": dataset_version,
                "original": original,
                "original_scanner_finding_id": c.get("finding_id"),
                "original_scanner_name": scanner,
                "original_raw_alert": c.get("alert") or c.get("template_id"),
                "artifact_reference": {
                    "artifact_sha256": c.get("artifact_sha256"),
                    "cas_ref": f"cas:sha256:{c.get('artifact_sha256')}" if c.get("artifact_sha256") else None,
                },
                "observation_reference": {"observation_id": c.get("observation_id")},
                "target_asset": asset,
                "endpoint_or_url": norm_endpoint,
                "scanner_template_or_rule_id": rule_id,
                "matcher_or_evidence_type": matcher or evidence_type,
                "detection_timestamp": timestamp,
                "original_severity": severity,
                "original_scanner_confidence": confidence,
                "normalized_category": norm_cat,
                "normalized_title": norm_title,
                "normalized_asset": "http://127.0.0.1:3000",
                "normalized_endpoint": norm_endpoint,
                "normalized_evidence_type": evidence_type,
                "normalization_rationale": rationale,
                "raw_nuclei_attached": bool(scanner == "nuclei_scan" and nuclei_assign[idx]),
                "raw_zap_attached": bool(
                    scanner == "zap_passive_or_active" and _match_zap(c, zap_alerts)
                ),
            }
        )

    return {
        "schema_version": dataset_version,
        "source": "phase8_real_autonomous_pilot/candidate_findings.json",
        "n_original_candidates": len(candidates),
        "n_normalized": len(normalized),
        "n_zap_raw_alerts": len(zap_alerts),
        "n_nuclei_raw_rows": len(nuclei_rows),
        "findings": normalized,
    }
