"""Classify scanner findings into vulnerability categories for tool recommendation."""

from __future__ import annotations

import re
from typing import Any

from research.finding_recommendation_v1.registry_alignment import preferred_tool_for_category

# Ordered rules: first match wins (category label). Preferred tool comes from mapping v2.
_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"sql[\s_-]?inject|sqli|union\s+select", re.I), "sql_injection"),
    (re.compile(r"\bxss\b|cross[\s_-]?site\s+script|html\s+element\s+attribute", re.I), "xss"),
    (re.compile(r"csrf|anti[\s_-]?csrf", re.I), "csrf"),
    (re.compile(r"clickjack|x[\s_-]?frame", re.I), "clickjacking"),
    (re.compile(r"content[\s_-]?security[\s_-]?policy|\bcsp\b", re.I), "csp"),
    (re.compile(r"ssl|tls|certificate|https\s+misconfig|heartbleed", re.I), "tls"),
    (re.compile(r"directory|path\s+travers|fuzz|backup\s+file|hidden\s+file", re.I), "content_discovery"),
    (re.compile(r"\bwaf\b|web\s+application\s+firewall", re.I), "waf"),
    (re.compile(r"secret|api[\s_-]?key|credential\s+leak|gitleaks", re.I), "secrets"),
    (re.compile(r"sast|source\s+code|semgrep|insecure\s+deserialization", re.I), "sast"),
    (re.compile(r"lynis|host\s+(os|audit|hardening)|linux\s+hardening|cis\s+benchmark", re.I), "host_security"),
    (re.compile(r"prowler|cloud\s+(security|posture|misconfig)|aws\s+cis|azure\s+security|gcp\s+security", re.I), "cloud_security"),
    (re.compile(r"cookie|httponly|samesite|session", re.I), "cookie_security"),
    (re.compile(r"server\s+header|technology|fingerprint|whatweb", re.I), "tech_fingerprint"),
    (re.compile(r"open\s+port|port\s+scan|network\s+host", re.I), "network_recon"),
    (re.compile(r"crawl|spider|endpoint\s+discover", re.I), "crawl"),
    (re.compile(r"http\s+probe|alive\s+host|status\s+code", re.I), "http_probe"),
    # Prefer generic anomaly / insufficient-detail web alerts before broad "misconfig"
    (re.compile(r"generic\s+anomaly|insufficient\s+detail|anomalous\s+http", re.I), "web_alert"),
    (re.compile(r"nikto|misconfig|server\s+info", re.I), "web_misconfig"),
]


def finding_text(finding: dict[str, Any]) -> str:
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


def classify_finding(finding: dict[str, Any]) -> dict[str, str]:
    """Return finding_category and suggested_tool_id from finding content."""
    text = finding_text(finding)
    for pattern, category in _RULES:
        if pattern.search(text):
            return {
                "finding_category": category,
                "suggested_tool_id": preferred_tool_for_category(category),
                "match_source": "rule",
            }
    # Generic web alert → nuclei (mapping v2 preferred for web_alert)
    scanner = str(finding.get("scanner_source") or finding.get("scanner") or "")
    if "zap" in scanner.lower() or "nuclei" in scanner.lower() or "web" in text.lower():
        return {
            "finding_category": "web_alert",
            "suggested_tool_id": preferred_tool_for_category("web_alert"),
            "match_source": "default_web",
        }
    return {
        "finding_category": "unknown",
        "suggested_tool_id": preferred_tool_for_category("unknown"),
        "match_source": "fallback",
    }
