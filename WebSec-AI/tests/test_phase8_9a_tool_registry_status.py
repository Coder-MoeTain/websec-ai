"""Phase 8.9A — Security Tool Registry status accuracy (non-invasive)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from research.phase8_command_center_v1 import service as svc
from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs
from research.tool_registry_v1.status import (
    WEB_LAB_OUT_OF_SCOPE_IDS,
    command_center_tools_status,
    enrich_tool_status,
    registry_phase89_ids,
    scope_status_for,
)
from research.tool_registry_v1.schemas import ToolKind, ToolSpec, Domain, ExecutionMode
from src.web.app import create_app


PHASE89 = registry_phase89_ids()


def test_registry_includes_phase89_tools():
    reg = UnifiedToolRegistry(build_default_specs())
    for tid in PHASE89:
        spec = reg.require(tid)
        assert spec.tool_kind == ToolKind.REAL_TOOL
        assert spec.executable_names
        assert spec.input_schema.get("type") == "object"
        assert "operation" in (spec.input_schema.get("properties") or {})


def test_registry_completeness_cc_panel_ids():
    rows = command_center_tools_status(probe=False, preflight_inventory={})
    ids = {r["tool_id"] for r in rows}
    for tid in [
        "nmap_scan",
        "zap_passive_or_active",
        "nuclei_scan",
        "nikto_scan",
        "lynis_audit",
        "prowler_scan",
        *PHASE89,
    ]:
        assert tid in ids


def test_installation_versus_scope_distinction():
    """Installed cloud tools must not be labeled NOT_INSTALLED solely for scope."""
    reg = UnifiedToolRegistry(build_default_specs())
    prowler = enrich_tool_status(
        reg.require("prowler_scan"),
        preflight_installed=True,
        probe=False,
    )
    assert prowler["scope_status"] == "OUT_OF_SCOPE"
    assert prowler["status"] == "OUT_OF_SCOPE"
    assert prowler["installation_status"] == "INSTALLED"
    assert prowler["status"] != "NOT_INSTALLED"
    assert prowler["detail"] == "excluded_web_only_scope"
    lynis = enrich_tool_status(
        reg.require("lynis_audit"),
        preflight_installed=True,
        probe=False,
    )
    assert lynis["scope_status"] == "IN_SCOPE"
    assert lynis["installation_status"] == "INSTALLED"
    assert lynis["status"] != "NOT_INSTALLED"

    nikto = enrich_tool_status(
        reg.require("nikto_scan"),
        preflight_installed=False,
        probe=False,
    )
    assert nikto["scope_status"] == "IN_SCOPE"
    assert nikto["installation_status"] == "NOT_INSTALLED"
    assert nikto["status"] == "NOT_INSTALLED"


def test_missing_executable_handling():
    spec = ToolSpec(
        tool_id="ffuf_scan",
        tool_name="FFUF",
        domain=Domain.WEB_APPLICATION,
        description="x",
        adapter="adapter_ffuf",
        tool_kind=ToolKind.REAL_TOOL,
        executable_names=["ffuf_definitely_missing_xyz"],
        version_args=["-V"],
    )
    row = enrich_tool_status(spec, probe=True)
    assert row["installation_status"] == "NOT_INSTALLED"
    assert row["runtime_status"] == "UNAVAILABLE"
    assert row["status"] == "NOT_INSTALLED"
    assert row["unavailable_reason"]


def test_status_mapping_fields_present():
    rows = command_center_tools_status(
        probe=False,
        preflight_inventory={"nmap": True, "nikto": False, "lynis": True},
        artifacts_by_tool={
            "nmap_scan": {
                "execution_id": "exec_x",
                "exit_code": 0,
                "version": "7.x",
                "duration_ms": 10,
            }
        },
    )
    by_id = {r["tool_id"]: r for r in rows}
    nmap = by_id["nmap_scan"]
    for key in (
        "tool_class",
        "installation_status",
        "runtime_status",
        "scope_status",
        "authorization_status",
        "version",
        "last_execution_status",
        "unavailable_reason",
    ):
        assert key in nmap
    assert nmap["last_execution_status"] == "COMPLETED"
    assert nmap["status"] == "COMPLETED"
    assert by_id["lynis_audit"]["scope_status"] == "IN_SCOPE"
    assert by_id["gitleaks_scan"]["scope_status"] == "IN_SCOPE"
    assert by_id["semgrep_scan"]["scope_status"] == "IN_SCOPE"
    assert by_id["sqlmap_scan"]["scope_status"] == "IN_SCOPE"
    assert by_id["sqlmap_scan"]["authorization_status"] == "REQUIRES_AUTHORIZATION"


def test_scope_helpers():
    assert scope_status_for("nmap_scan") == "IN_SCOPE"
    assert scope_status_for("lynis_audit") == "IN_SCOPE"
    assert scope_status_for("prowler_scan") == "OUT_OF_SCOPE"
    assert "prowler_scan" in WEB_LAB_OUT_OF_SCOPE_IDS
    assert "semgrep_scan" not in WEB_LAB_OUT_OF_SCOPE_IDS


def test_service_tools_status_api_compat():
    # probe=False keeps tests deterministic / non-invasive in CI without PATH variance for nikto
    rows = svc.tools_status(probe=False)
    by_id = {r["tool_id"]: r for r in rows}
    assert by_id["prowler_scan"]["status"] == "OUT_OF_SCOPE"
    assert by_id["prowler_scan"]["detail"] == "excluded_web_only_scope"
    assert by_id["lynis_audit"]["scope_status"] == "IN_SCOPE"
    assert "installation_status" in by_id["lynis_audit"]
    assert "sqlmap_scan" in by_id
    assert "dalfox_scan" in by_id


def test_tools_api_endpoint_standardized_fields():
    client = TestClient(create_app())
    r = client.get("/api/research/command-center/tools")
    assert r.status_code == 200
    tools = {t["tool_id"]: t for t in r.json()["tools"]}
    assert tools["prowler_scan"]["status"] == "OUT_OF_SCOPE"
    assert tools["prowler_scan"]["scope_status"] == "OUT_OF_SCOPE"
    assert tools["lynis_audit"]["scope_status"] == "IN_SCOPE"
    assert tools["nmap_scan"]["status"] == "COMPLETED"
    assert "sqlmap_scan" in tools
    assert tools["sqlmap_scan"]["tool_class"] in {"REAL", "OFFLINE"}
    # Never confuse scope with install for lynis when preflight said installed
    if tools["lynis_audit"].get("installation_status") == "INSTALLED":
        assert tools["lynis_audit"]["status"] != "NOT_INSTALLED"
