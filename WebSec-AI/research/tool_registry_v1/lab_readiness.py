"""Real scanner lab readiness matrix (install/version only — no target scans)."""

from __future__ import annotations

from research.tool_registry_v1.detect import detect_install
from research.tool_registry_v1.registry import UnifiedToolRegistry
from research.tool_registry_v1.schemas import ToolKind


def scanner_readiness_matrix() -> list[dict]:
    reg = UnifiedToolRegistry()
    rows = []
    for spec in reg.by_kind(ToolKind.REAL_TOOL):
        info = detect_install(spec.executable_names, spec.version_args)
        rows.append(
            {
                "tool_id": spec.tool_id,
                "tool_name": spec.tool_name,
                "tool_kind": spec.tool_kind.value,
                "installed": info.installed,
                "path": info.path,
                "version": info.version,
                "version_verified": bool(info.installed and info.version),
                "execution_tested_real_target": False,
                "agent_integrated_real": False,
                "e2e_validated": False,
                "status": "INSTALLED" if info.installed else "NOT_INSTALLED",
                "note": "Target scans require Stage C approval; adapters fail closed without LabAuthorization.allow_real_scanner_execution.",
            }
        )
    return rows
