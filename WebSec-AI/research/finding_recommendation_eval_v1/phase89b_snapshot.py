"""Immutable Phase 8.9B classify + offline policy snapshot (pre mapping-v2).

Used only for comparative evaluation in Phase 8.9G. Production code paths use
registry_alignment mapping v2 (8.9F). Do not import this into recommend/infer.
"""

from __future__ import annotations

import re
from typing import Any

# Exact pre-8.9F rule table (from git HEAD prior to registry_alignment wiring).
_RULES_8_9B: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"sql[\s_-]?inject|sqli|union\s+select", re.I), "sql_injection", "sqlmap_scan"),
    (re.compile(r"\bxss\b|cross[\s_-]?site\s+script|html\s+element\s+attribute", re.I), "xss", "dalfox_scan"),
    (re.compile(r"csrf|anti[\s_-]?csrf", re.I), "csrf", "zap_passive_or_active"),
    (re.compile(r"clickjack|x[\s_-]?frame", re.I), "clickjacking", "nuclei_scan"),
    (re.compile(r"content[\s_-]?security[\s_-]?policy|\bcsp\b", re.I), "csp", "nuclei_scan"),
    (re.compile(r"ssl|tls|certificate|https\s+misconfig|heartbleed", re.I), "tls", "testssl_scan"),
    (re.compile(r"directory|path\s+travers|fuzz|backup\s+file|hidden\s+file", re.I), "content_discovery", "ffuf_scan"),
    (re.compile(r"\bwaf\b|web\s+application\s+firewall", re.I), "waf", "wafw00f_detect"),
    (re.compile(r"secret|api[\s_-]?key|credential\s+leak|gitleaks", re.I), "secrets", "gitleaks_scan"),
    (re.compile(r"sast|source\s+code|semgrep|insecure\s+deserialization", re.I), "sast", "semgrep_scan"),
    (re.compile(r"lynis|host\s+(os|audit|hardening)|linux\s+hardening|cis\s+benchmark", re.I), "host_security", "lynis_audit"),
    (re.compile(r"prowler|cloud\s+(security|posture|misconfig)|aws\s+cis|azure\s+security|gcp\s+security", re.I), "cloud_security", "prowler_scan"),
    (re.compile(r"cookie|httponly|samesite|session", re.I), "cookie_security", "nuclei_scan"),
    (re.compile(r"server\s+header|technology|fingerprint|whatweb", re.I), "tech_fingerprint", "whatweb_scan"),
    (re.compile(r"open\s+port|port\s+scan|network\s+host", re.I), "network_recon", "nmap_scan"),
    (re.compile(r"crawl|spider|endpoint\s+discover", re.I), "crawl", "katana_crawl"),
    (re.compile(r"http\s+probe|alive\s+host|status\s+code", re.I), "http_probe", "httpx_probe"),
    (re.compile(r"nikto|misconfig|server\s+info", re.I), "web_misconfig", "nikto_scan"),
]


def _finding_text(finding: dict[str, Any]) -> str:
    parts = [
        finding.get("alert"),
        finding.get("normalized_title"),
        finding.get("title"),
        finding.get("category"),
        finding.get("finding_category"),
        finding.get("name"),
        finding.get("description"),
        finding.get("risk"),
    ]
    return " ".join(str(p) for p in parts if p)


def classify_finding_8_9b(finding: dict[str, Any]) -> dict[str, str]:
    text = _finding_text(finding)
    for pattern, category, tool_id in _RULES_8_9B:
        if pattern.search(text):
            return {
                "finding_category": category,
                "suggested_tool_id": tool_id,
                "match_source": "rule_8_9b",
            }
    scanner = str(finding.get("scanner_source") or finding.get("scanner") or "")
    if "zap" in scanner.lower() or "nuclei" in scanner.lower() or "web" in text.lower():
        return {
            "finding_category": "web_alert",
            "suggested_tool_id": "nuclei_scan",
            "match_source": "default_web_8_9b",
        }
    return {
        "finding_category": "unknown",
        "suggested_tool_id": "whatweb_scan",
        "match_source": "fallback_8_9b",
    }


def offline_policy_proposal_8_9b(
    finding: dict[str, Any],
    *,
    evidence_refs: list[str],
) -> dict[str, Any]:
    clf = classify_finding_8_9b(finding)
    tool_id = clf["suggested_tool_id"]
    category = clf["finding_category"]
    title = (
        finding.get("alert")
        or finding.get("normalized_title")
        or finding.get("title")
        or category
    )
    return {
        "recommended_tool_id": tool_id,
        "recommendation_reason": (
            f"Phase 8.9B offline policy: classified as {category}; tool {tool_id}."
        ),
        "expected_evidence": (
            f"Corroborating observations from {tool_id} "
            f"({len(evidence_refs)} evidence ref(s))."
        ),
        "confidence": "medium",
        "finding_category": category,
        "finding_title": str(title),
        "recommendation_source": "phase8_9b_offline_policy_snapshot",
        "inference_mode": "GATED_OFFLINE_POLICY",
        "mapping_version": "phase8_9b_inline_rules",
        "raw_response": None,
        "prompt_sha256": None,
    }
