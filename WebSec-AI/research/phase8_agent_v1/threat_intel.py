"""Phase 8.28 — Threat Intelligence Integration (offline mapping only).

Maps findings to CWE/OWASP/ATT&CK *candidates* only when detection types match
known local catalogs. Never auto-assigns CVE from name similarity alone.
No HTTP / NVD live fetch in this pack.
"""

from __future__ import annotations

from typing import Any

from research.autonomous_execution_v1.events import utc_now

# Local static catalog — research mapping aids, not live intel feeds
_LOCAL_MAP = {
    "missing security header": {
        "cwe": ["CWE-693"],
        "owasp": ["A05:2021-Security Misconfiguration"],
        "attack": ["T1190"],
        "validation": "heuristic_local_catalog",
    },
    "web_alert": {
        "cwe": ["CWE-16"],
        "owasp": ["A05:2021-Security Misconfiguration"],
        "attack": ["T1190"],
        "validation": "heuristic_local_catalog",
    },
    "open_port": {
        "cwe": ["CWE-200"],
        "owasp": [],
        "attack": ["T1046"],
        "validation": "heuristic_local_catalog",
    },
    "host_suggestion": {
        "cwe": ["CWE-16"],
        "owasp": [],
        "attack": ["T1082"],
        "validation": "heuristic_local_catalog",
    },
    "cloud_check": {
        "cwe": ["CWE-16"],
        "owasp": [],
        "attack": ["T1580"],
        "validation": "heuristic_local_catalog",
    },
}


def map_threat_intelligence(verification: dict[str, Any]) -> dict[str, Any]:
    rows = []
    for f in verification.get("findings") or []:
        # Require evidence refs — do not map bare names
        if not f.get("raw_evidence_reference") or not f.get("observation_reference"):
            rows.append(
                {
                    "finding_id": f.get("finding_id"),
                    "mapped": False,
                    "reason": "missing_evidence_refs",
                    "cve": [],
                    "cwe": [],
                    "owasp": [],
                    "attack": [],
                }
            )
            continue
        key = str(f.get("detection_type") or "").lower()
        title = str(f.get("title") or "").lower()
        hit = _LOCAL_MAP.get(key) or _LOCAL_MAP.get(title)
        if not hit:
            rows.append(
                {
                    "finding_id": f.get("finding_id"),
                    "mapped": False,
                    "reason": "no_local_catalog_match",
                    "cve": [],
                    "cwe": [],
                    "owasp": [],
                    "attack": [],
                    "note": "Name similarity alone does not assign CVE",
                }
            )
            continue
        rows.append(
            {
                "finding_id": f.get("finding_id"),
                "mapped": True,
                "cve": [],  # never auto-fill CVE without validated feed+evidence
                "cwe": list(hit.get("cwe") or []),
                "owasp": list(hit.get("owasp") or []),
                "attack": list(hit.get("attack") or []),
                "source_provenance": "phase8_28_local_static_catalog",
                "freshness": "static_offline_not_live_feed",
                "validation_status": hit.get("validation"),
                "evidence_bound": True,
            }
        )
    return {
        "schema_version": "websec_phase8_28_threat_intel_v1.0.0",
        "created_at": utc_now(),
        "live_nvd_fetch": False,
        "live_cisa_kev_fetch": False,
        "n_findings": len(verification.get("findings") or []),
        "n_mapped": sum(1 for r in rows if r.get("mapped")),
        "mappings": rows,
        "note": (
            "Offline catalog heuristics only. CVE never assigned by name similarity. "
            "NVD/CISA KEV/ATT&CK live feeds not queried in this pack."
        ),
    }
