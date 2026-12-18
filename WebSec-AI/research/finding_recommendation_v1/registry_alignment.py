"""Authoritative registry alignment for finding→tool recommendations (Phase 8.9F).

Canonical tool IDs come only from tool_registry_v1. Non-canonical model strings
are documented for analysis — they must NOT silently pass validation.
"""

from __future__ import annotations

from typing import Any

from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs
from research.tool_registry_v1.status import WEB_LAB_OUT_OF_SCOPE_IDS, WEB_LAB_TARGET

MAPPING_VERSION = "tool_mapping_v2.0.0"

# Finding category → preferred canonical tool_id (must exist in registry).
CATEGORY_PREFERRED_TOOL: dict[str, str] = {
    "sql_injection": "sqlmap_scan",
    "xss": "dalfox_scan",
    "csrf": "zap_passive_or_active",
    "clickjacking": "nuclei_scan",
    "csp": "nuclei_scan",
    "tls": "testssl_scan",
    "content_discovery": "ffuf_scan",
    "waf": "wafw00f_detect",
    "secrets": "gitleaks_scan",
    "sast": "semgrep_scan",
    "host_security": "lynis_audit",
    "cloud_security": "prowler_scan",
    "cookie_security": "nuclei_scan",
    "tech_fingerprint": "whatweb_scan",
    "network_recon": "nmap_scan",
    "crawl": "katana_crawl",
    "http_probe": "httpx_probe",
    "web_misconfig": "nikto_scan",
    "web_alert": "nuclei_scan",
    "unknown": "whatweb_scan",
}

# Acceptable alternatives (still canonical IDs only).
CATEGORY_ACCEPTABLE_TOOLS: dict[str, list[str]] = {
    "sql_injection": ["sqlmap_scan"],
    "xss": ["dalfox_scan"],
    "csrf": ["zap_passive_or_active", "nuclei_scan"],
    "csp": ["nuclei_scan", "zap_passive_or_active"],
    "tls": ["testssl_scan"],
    "content_discovery": ["ffuf_scan", "katana_crawl"],
    "tech_fingerprint": ["whatweb_scan", "httpx_probe"],
    "crawl": ["katana_crawl", "ffuf_scan"],
    "web_alert": ["nuclei_scan", "whatweb_scan", "httpx_probe", "nikto_scan"],
    "waf": ["wafw00f_detect"],
    "cookie_security": ["nuclei_scan", "zap_passive_or_active"],
    "clickjacking": ["nuclei_scan", "zap_passive_or_active"],
}

# Observed non-canonical model strings from Phase 8.9E — documentation only.
# These MUST remain rejected by validate_recommended_tool (no silent alias bypass).
NON_CANONICAL_MODEL_STRINGS_OBSERVED: dict[str, dict[str, str]] = {
    "zap_active_scan": {
        "observed_in": "phase8_9e_frozen_live_eval",
        "issue": "not_a_registry_tool_id",
        "nearest_canonical_tool_id": "zap_passive_or_active",
        "resolution": "prompt_and_catalog_clarity_only_do_not_alias_in_validator",
    },
}


def canonical_tool_catalog() -> list[dict[str, Any]]:
    reg = UnifiedToolRegistry(build_default_specs())
    rows: list[dict[str, Any]] = []
    for spec in reg.list():
        tid = spec.tool_id
        cats = [c for c, t in CATEGORY_PREFERRED_TOOL.items() if t == tid]
        cats += [
            c
            for c, alts in CATEGORY_ACCEPTABLE_TOOLS.items()
            if tid in alts and c not in cats
        ]
        rows.append(
            {
                "tool_id": tid,
                "display_name": spec.tool_name,
                "domain": spec.domain.value,
                "description": (spec.description or "")[:300],
                "active_scan": bool(spec.active_scan),
                "authorization_requirements": list(spec.authorization_requirements or []),
                "input_schema_keys": sorted((spec.input_schema or {}).get("properties", {}).keys())
                if isinstance(spec.input_schema, dict)
                else [],
                "web_lab_scope": (
                    "OUT_OF_SCOPE" if tid in WEB_LAB_OUT_OF_SCOPE_IDS else "IN_SCOPE"
                ),
                "web_lab_target": WEB_LAB_TARGET,
                "supported_finding_categories": sorted(set(cats)),
                "availability_note": "Installation/runtime probed separately; recommendation ≠ execution",
            }
        )
    return rows


def build_tool_mapping_v2() -> dict[str, Any]:
    catalog = canonical_tool_catalog()
    ids = {r["tool_id"] for r in catalog}
    # Integrity: preferred/acceptable must be canonical
    bad_pref = {c: t for c, t in CATEGORY_PREFERRED_TOOL.items() if t not in ids}
    bad_acc = {
        c: [t for t in alts if t not in ids]
        for c, alts in CATEGORY_ACCEPTABLE_TOOLS.items()
        if any(t not in ids for t in alts)
    }
    return {
        "mapping_version": MAPPING_VERSION,
        "web_lab_target": WEB_LAB_TARGET,
        "canonical_tool_ids": sorted(ids),
        "category_preferred_tool": dict(CATEGORY_PREFERRED_TOOL),
        "category_acceptable_tools": {k: list(v) for k, v in CATEGORY_ACCEPTABLE_TOOLS.items()},
        "non_canonical_model_strings_observed": dict(NON_CANONICAL_MODEL_STRINGS_OBSERVED),
        "silent_alias_bypass_enabled": False,
        "validator_policy": (
            "Only exact canonical tool_id values pass registry validation. "
            "Nearest-canonical hints are documentation for prompt design, not acceptance aliases."
        ),
        "integrity": {
            "preferred_ids_all_canonical": not bad_pref,
            "acceptable_ids_all_canonical": not any(bad_acc.values()),
            "bad_preferred": bad_pref,
            "bad_acceptable": {k: v for k, v in bad_acc.items() if v},
        },
        "catalog": catalog,
    }


def preferred_tool_for_category(category: str) -> str:
    return CATEGORY_PREFERRED_TOOL.get(category, CATEGORY_PREFERRED_TOOL["unknown"])
