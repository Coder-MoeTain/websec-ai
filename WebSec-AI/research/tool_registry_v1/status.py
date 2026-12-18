"""Standardized Security Tool status fields for Command Center (Phase 8.9A).

Non-invasive: uses detect_install / version probes only — never launches assessments.
"""

from __future__ import annotations

from typing import Any, Literal

from research.tool_registry_v1.detect import InstallInfo, detect_install
from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs
from research.tool_registry_v1.schemas import Domain, ToolKind, ToolSpec

ToolClass = Literal["REAL", "MOCK", "OFFLINE"]

# Default Command Center lab target — scope judgements are relative to this URL only.
WEB_LAB_TARGET = "http://127.0.0.1:3000"

# Tools whose domain does not apply to the default web-lab URL target.
WEB_LAB_OUT_OF_SCOPE_IDS = frozenset(
    {
        "lynis_audit",  # host OS auditor
        "prowler_scan",  # cloud posture
        "gitleaks_scan",  # repository secrets — needs a repo path, not the lab URL
        "semgrep_scan",  # SAST — needs source tree, not the lab URL
    }
)

# Primary tools shown in Command Center Security Tools panel (ordered).
CC_TOOL_IDS = [
    "nmap_scan",
    "zap_passive_or_active",
    "nuclei_scan",
    "nikto_scan",
    "lynis_audit",
    "prowler_scan",
    "sqlmap_scan",
    "ffuf_scan",
    "testssl_scan",
    "whatweb_scan",
    "httpx_probe",
    "katana_crawl",
    "wafw00f_detect",
    "dalfox_scan",
    "gitleaks_scan",
    "semgrep_scan",
]


def tool_class_for(spec: ToolSpec, *, installed: bool, scope_status: str) -> ToolClass:
    if spec.tool_kind == ToolKind.MOCK_TOOL:
        return "MOCK"
    if spec.tool_kind != ToolKind.REAL_TOOL:
        return "OFFLINE"
    if not installed or scope_status == "OUT_OF_SCOPE":
        return "OFFLINE"
    return "REAL"


def scope_status_for(tool_id: str) -> str:
    if tool_id in WEB_LAB_OUT_OF_SCOPE_IDS:
        return "OUT_OF_SCOPE"
    return "IN_SCOPE"


def legacy_status(
    *,
    installation_status: str,
    scope_status: str,
    last_execution_status: str,
) -> str:
    """Backward-compatible single status used by existing tests/UI runtime map."""
    if scope_status == "OUT_OF_SCOPE":
        return "OUT_OF_SCOPE"
    if installation_status == "NOT_INSTALLED":
        return "NOT_INSTALLED"
    if last_execution_status == "COMPLETED":
        return "COMPLETED"
    if last_execution_status == "EXECUTION_FAILED":
        return "FAILED"
    return "IDLE"


def unavailable_reason_for(
    *,
    installation_status: str,
    scope_status: str,
    authorization_status: str,
    install_error: str | None,
    detail: str | None = None,
) -> str | None:
    if scope_status == "OUT_OF_SCOPE":
        return detail or "Outside default web-lab scope (http://127.0.0.1:3000)"
    if installation_status == "NOT_INSTALLED":
        return install_error or "Executable not found in Agent runtime PATH"
    if authorization_status == "REQUIRES_AUTHORIZATION":
        return "Requires explicit session authorization_v1 before execution"
    return detail


def enrich_tool_status(
    spec: ToolSpec,
    *,
    preflight_installed: bool | None = None,
    artifact: dict[str, Any] | None = None,
    live_authorized: bool = False,
    probe: bool = True,
) -> dict[str, Any]:
    """Build standardized status dict for one registry tool.

    ``probe=True`` runs non-invasive install/version detection.
    """
    info: InstallInfo
    if probe and spec.executable_names:
        info = detect_install(spec.executable_names, spec.version_args)
    else:
        info = InstallInfo(
            installed=bool(preflight_installed),
            path=None,
            version=None,
            error=None if preflight_installed else "NOT_PROBED",
        )

    # Prefer live probe; fall back to sealed preflight evidence when probe misses.
    installed = bool(info.installed or preflight_installed)
    installation_status = "INSTALLED" if installed else "NOT_INSTALLED"
    runtime_status = "AVAILABLE" if info.installed else ("UNAVAILABLE" if installed else "UNAVAILABLE")
    # If preflight said installed but probe failed → UNAVAILABLE_IN_RUNTIME semantics
    if preflight_installed and not info.installed:
        runtime_status = "UNAVAILABLE"
        install_note = "Recorded in historical preflight but not found in current Agent runtime"
    else:
        install_note = None

    scope = scope_status_for(spec.tool_id)
    auth_status = (
        "AUTHORIZED"
        if live_authorized and installed and scope != "OUT_OF_SCOPE"
        else "REQUIRES_AUTHORIZATION"
    )

    last_execution_status = "NOT_RUN"
    if artifact:
        exit_code = artifact.get("exit_code")
        if artifact.get("execution_id"):
            if exit_code == 0 or (exit_code is None and artifact.get("ok") is not False):
                last_execution_status = "COMPLETED"
            else:
                last_execution_status = "EXECUTION_FAILED"

    klass = tool_class_for(spec, installed=installed, scope_status=scope)
    status = legacy_status(
        installation_status=installation_status,
        scope_status=scope,
        last_execution_status=last_execution_status,
    )
    reason = unavailable_reason_for(
        installation_status=installation_status,
        scope_status=scope,
        authorization_status=auth_status,
        install_error=info.error or install_note,
        detail="excluded_web_only_scope" if scope == "OUT_OF_SCOPE" else install_note,
    )
    # Stable detail codes for existing API tests / UI reasons
    if scope == "OUT_OF_SCOPE":
        detail = "excluded_web_only_scope"
    elif installation_status == "NOT_INSTALLED":
        detail = "not_on_path_at_preflight" if preflight_installed is False or not info.installed else "not_on_path"
    elif last_execution_status == "COMPLETED":
        detail = "pilot_execution_recorded"
    elif install_note:
        detail = "unavailable_in_runtime"
    else:
        detail = "installed_no_pilot_execution"

    version = info.version or (artifact or {}).get("version")

    return {
        "tool_id": spec.tool_id,
        "name": spec.tool_name,
        "display_name": spec.tool_name,
        "category": spec.domain.value,
        "description": spec.description,
        "tool_kind": spec.tool_kind.value,
        "tool_class": klass,
        "installation_status": installation_status,
        "runtime_status": runtime_status,
        "scope_status": scope,
        "authorization_status": auth_status,
        "version": version,
        "last_execution_status": last_execution_status,
        "unavailable_reason": reason,
        # Backward-compatible / UI fields
        "status": status,
        "available": installed and scope != "OUT_OF_SCOPE" and bool(info.installed or preflight_installed),
        "detail": detail,
        "executable_path": info.path,
        "executable_names": list(spec.executable_names),
        "active_scan": bool(spec.active_scan),
        "timeout": spec.timeout,
        "input_schema": spec.input_schema,
        "adapter": spec.adapter,
        "is_mock": spec.tool_kind == ToolKind.MOCK_TOOL,
        "last_execution_id": (artifact or {}).get("execution_id"),
        "duration_ms": (artifact or {}).get("duration_ms"),
        "exit_code": (artifact or {}).get("exit_code"),
        "observation_id": (artifact or {}).get("observation_id"),
        "artifact_sha256": (artifact or {}).get("artifact_sha256"),
        "web_lab_target": WEB_LAB_TARGET,
        "probe_error": info.error,
    }


def command_center_tools_status(
    *,
    preflight_inventory: dict[str, Any] | None = None,
    artifacts_by_tool: dict[str, dict[str, Any]] | None = None,
    live_authorized: bool = False,
    probe: bool = True,
    include_research_tools: bool = False,
) -> list[dict[str, Any]]:
    """Status rows for Command Center Security Tools panel."""
    reg = UnifiedToolRegistry(build_default_specs())
    inv = preflight_inventory or {}
    arts = artifacts_by_tool or {}
    # ui_key aliases used in sealed preflight inventory
    ui_keys = {
        "nmap_scan": "nmap",
        "zap_passive_or_active": "zap",
        "nuclei_scan": "nuclei",
        "nikto_scan": "nikto",
        "lynis_audit": "lynis",
        "prowler_scan": "prowler",
    }

    rows: list[dict[str, Any]] = []
    for tool_id in CC_TOOL_IDS:
        spec = reg.get(tool_id)
        if spec is None:
            continue
        if not include_research_tools and spec.domain == Domain.RESEARCH:
            continue
        key = ui_keys.get(tool_id, tool_id)
        pre_inst = inv.get(key)
        if pre_inst is None:
            pre_inst = inv.get(tool_id)
        row = enrich_tool_status(
            spec,
            preflight_installed=bool(pre_inst) if pre_inst is not None else None,
            artifact=arts.get(tool_id),
            live_authorized=live_authorized,
            probe=probe,
        )
        rows.append(row)
    return rows


def registry_phase89_ids() -> list[str]:
    return [
        "sqlmap_scan",
        "ffuf_scan",
        "testssl_scan",
        "whatweb_scan",
        "httpx_probe",
        "katana_crawl",
        "wafw00f_detect",
        "dalfox_scan",
        "gitleaks_scan",
        "semgrep_scan",
    ]
