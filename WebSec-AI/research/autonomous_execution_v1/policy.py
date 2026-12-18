"""Strict autonomous allowlist and budgets for Phase 8.11."""

from __future__ import annotations

from typing import Any

from research.tool_registry_v1.status import WEB_LAB_TARGET

LAB_TARGET = WEB_LAB_TARGET  # http://127.0.0.1:3000 only

# Tools permitted for autonomous execution AFTER session authorization.
# sqlmap / dalfox / ffuf / etc. intentionally excluded from autonomous LIVE/DRY allowlist.
AUTONOMOUS_ALLOWLIST: dict[str, dict[str, Any]] = {
    "nmap_scan": {
        "modes": ["version", "port_3000_only"],
        "required_args": {"host": "127.0.0.1", "ports": "3000"},
        "forbidden_args": ["script", "scripts", "-A", "-sC"],
        "action_class": "network_discovery",
        "notes": "Lab host + port 3000 only",
    },
    "zap_passive_or_active": {
        "modes": ["passive_only"],
        "required_args": {"target_url": LAB_TARGET, "mode": "passive"},
        "forbidden_args": ["active", "attack", "ajax"],
        "action_class": "passive_web",
        "notes": "Passive scanning only",
    },
    "nuclei_scan": {
        "modes": ["safe_templates_only"],
        "required_args": {"target": LAB_TARGET},
        "allowed_templates": [
            "http/misconfiguration/",
            "http/technologies/",
            "ssl/",
            "dns/",
            "network/",
        ],
        "banned_template_tokens": ["dos", "intrusive", "takeover", "fuzz", "brute", "exploit"],
        "action_class": "template_web_safe",
        "notes": "Non-intrusive templates only",
    },
    "nikto_scan": {
        "modes": ["enabled_if_policy"],
        "required_args": {"target": LAB_TARGET},
        "requires_session_flag": "enable_nikto",
        "action_class": "passive_web",
        "notes": "Only if session policy enable_nikto=true",
    },
    "echo_probe": {
        "modes": ["offline_probe"],
        "required_args": {},
        "action_class": "offline_probe",
        "notes": "Safe offline probe for DRY_RUN demos",
    },
    "mock_scanner_fixture": {
        "modes": ["offline_probe"],
        "required_args": {},
        "action_class": "offline_probe",
        "notes": "Mock fixture for tests — never pretends to be a real scanner finding confirmation",
    },
}

# Explicitly blocked from autonomous selection in this phase
AUTONOMOUS_BLOCKED_TOOLS = frozenset(
    {
        "sqlmap_scan",
        "dalfox_scan",
        "ffuf_scan",
        "katana_crawl",
        "wafw00f_detect",
        "gitleaks_scan",
        "semgrep_scan",
        "lynis_audit",
        "prowler_scan",
        "testssl_scan",
        "whatweb_scan",
        "httpx_probe",
    }
)

DEFAULT_BUDGETS = {
    "max_tool_invocations": 3,
    "max_replan_cycles": 2,
    "max_identical_fingerprint": 1,
    "per_tool_timeout_seconds": 60.0,
    "session_timeout_seconds": 600.0,
    "max_stdout_bytes": 2_000_000,
    "max_stderr_bytes": 500_000,
}

SHELL_INJECTION_MARKERS = ("&&", "||", ";", "|", "`", "$(", "${", "\n", "\r", ">", "<")


def policy_document() -> dict[str, Any]:
    return {
        "schema_version": "websec_autonomous_policy_v1.0.0",
        "lab_target": LAB_TARGET,
        "allowlist": AUTONOMOUS_ALLOWLIST,
        "blocked_tools": sorted(AUTONOMOUS_BLOCKED_TOOLS),
        "budgets": DEFAULT_BUDGETS,
        "confirmed_finding_rule": "CONFIRMED remains human-only",
        "llm_cannot_issue_authorization": True,
        "live_requires": [
            "Operator session AgentAuthorization",
            "WEBSEC_CC_ALLOW_LIVE_SCAN=1",
            "authorization.allow_real_scanner_execution=true",
            "target exact match to lab URL",
        ],
    }
