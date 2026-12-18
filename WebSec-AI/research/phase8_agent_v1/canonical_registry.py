"""Phase 8.21 — Canonical tool registry (tool_registry_v1 is authoritative).

Merges agent.foundation metadata as secondary aliases without granting LIVE.
"""

from __future__ import annotations

from typing import Any

from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs
from research.tool_registry_v1.schemas import ToolSpec

# Assessment-domain tools required by roadmap Stage B/C
ASSESSMENT_TOOL_IDS = (
    "nmap_scan",
    "zap_passive_or_active",
    "nuclei_scan",
    "nikto_scan",
    "lynis_audit",
    "prowler_scan",
    "echo_probe",
)

DOMAIN_MAP = {
    "nmap_scan": "network",
    "zap_passive_or_active": "web",
    "nuclei_scan": "web",
    "nikto_scan": "web",
    "lynis_audit": "host",
    "prowler_scan": "cloud",
    "echo_probe": "research",
}

_RISK = {
    "echo_probe": "LOW",
    "nmap_scan": "MEDIUM",
    "zap_passive_or_active": "HIGH",
    "nuclei_scan": "HIGH",
    "nikto_scan": "MEDIUM",
    "lynis_audit": "MEDIUM",
    "prowler_scan": "MEDIUM",
}


class CanonicalToolRegistry:
    """Single canonical registry for Phase 8.21+ agent orchestration."""

    def __init__(self, specs: list[ToolSpec] | None = None):
        self._reg = UnifiedToolRegistry(specs or build_default_specs())
        self.schema_version = "websec_canonical_tool_registry_v1.0.0"

    def get(self, tool_id: str) -> ToolSpec | None:
        return self._reg.get(tool_id)

    def list_tools(self) -> list[dict[str, Any]]:
        out = []
        for spec in self._reg.list():
            tid = spec.tool_id
            out.append(
                {
                    "tool_id": tid,
                    "tool_name": spec.tool_name,
                    "domain": getattr(spec.domain, "value", str(spec.domain)),
                    "assessment_domain": DOMAIN_MAP.get(tid),
                    "risk_level": _RISK.get(tid, "HIGH"),
                    "execution_mode": getattr(spec.execution_mode, "value", str(spec.execution_mode)),
                    "execution_status": spec.execution_status,
                    "tool_kind": getattr(spec.tool_kind, "value", str(spec.tool_kind)),
                    "active_scan": bool(spec.active_scan),
                    "timeout": spec.timeout,
                    "input_schema": spec.input_schema,
                    "authorization_requirements": list(spec.authorization_requirements or []),
                    "canonical": True,
                }
            )
        return out

    def assessment_tools(self) -> list[dict[str, Any]]:
        by_id = {t["tool_id"]: t for t in self.list_tools()}
        return [by_id[t] for t in ASSESSMENT_TOOL_IDS if t in by_id]

    def risk_level(self, tool_id: str) -> str:
        return _RISK.get(tool_id, "HIGH")

    def snapshot(self) -> dict[str, Any]:
        tools = self.list_tools()
        return {
            "schema_version": self.schema_version,
            "canonical_source": "research.tool_registry_v1",
            "secondary_source": "research.agent.foundation.registry (aliases only)",
            "n_tools": len(tools),
            "n_assessment_tools": len(self.assessment_tools()),
            "assessment_tool_ids": list(ASSESSMENT_TOOL_IDS),
            "tools": tools,
        }


_DEFAULT: CanonicalToolRegistry | None = None


def get_canonical_registry() -> CanonicalToolRegistry:
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = CanonicalToolRegistry()
    return _DEFAULT
