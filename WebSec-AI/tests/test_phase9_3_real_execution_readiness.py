"""Phase 9.3 — Real execution readiness (no scanners / HTTP / GPU)."""

from __future__ import annotations

import os

import pytest

from research.autonomous_execution_v1.policy import LAB_TARGET
from research.phase8_agent_v1.ooda_loop import PILOT_LAB_PLAN
from research.phase8_agent_v1.real_execution_readiness import (
    DEFERRED_TOOLS,
    PILOT_LAB_TOOLS,
    assess_real_execution_readiness,
    planned_live_commands,
)
from research.phase8_agent_v1.tool_execution import map_tool_arguments
from research.practical.task_6_23.paths import EXPECTED_ADAPTER_SHA256


@pytest.fixture(autouse=True)
def _gates_closed(monkeypatch):
    for k in (
        "WEBSEC_MILESTONE_A_LIVE",
        "WEBSEC_MILESTONE_B_INFER",
        "WEBSEC_CC_ALLOW_LIVE_SCAN",
    ):
        monkeypatch.delenv(k, raising=False)


def test_pilot_plan_excludes_host_cloud():
    assert PILOT_LAB_TOOLS == ("nmap_scan", "zap_passive_or_active", "nuclei_scan")
    assert PILOT_LAB_PLAN == PILOT_LAB_TOOLS
    assert "lynis_audit" in DEFERRED_TOOLS
    assert "prowler_scan" in DEFERRED_TOOLS


def test_nmap_map_is_lab_port_3000_only():
    args = map_tool_arguments(
        "nmap_scan", target_url=LAB_TARGET, objective="readiness"
    )
    assert args["ports"] == "3000"
    assert args["host"] == "127.0.0.1"
    assert args["target"] == "127.0.0.1"


def test_planned_commands_are_lab_scoped_and_not_executed():
    planned = planned_live_commands()
    assert planned["target_scope"] == LAB_TARGET
    nmap = planned["tools"]["nmap_scan"]["adapter_argv_when_port_scan"]
    assert "127.0.0.1" in nmap
    assert "3000" in nmap
    nuclei = planned["tools"]["nuclei_scan"]["adapter_argv_when_template_scan"]
    assert LAB_TARGET in nuclei
    zap = planned["tools"]["zap_passive_or_active"]["adapter_argv_when_passive_scan"]
    assert "-autorun" in zap


def test_readiness_pack_gate_and_identity():
    pack = assess_real_execution_readiness(verify_adapter_hash=True)
    assert pack["mode"] == "READINESS_PREPARATION_ONLY"
    assert pack["execution_gate"]["scanners_launched"] is False
    assert pack["execution_gate"]["http_requests_sent"] is False
    assert pack["execution_gate"]["gpu_inference_run"] is False
    assert pack["ready_for_controlled_pilot_execution"] is False
    assert pack["frozen_identity"]["ok"] is True
    assert pack["frozen_identity"]["adapter_sha256"] == EXPECTED_ADAPTER_SHA256
    assert pack["frozen_identity"]["gpu_weights_loaded"] is False
    assert pack["inference_configuration"]["gate_open"] is False
    assert pack["authorization"]["llm_cannot_issue_authorization"] is True
    assert pack["authorization"]["out_of_scope_denied"] is True
    assert pack["authorization"]["lynis_not_approved"] is True
    assert pack["n_blocking"] >= 1
    assert any(b["id"] == "phase8_agent_live_not_wired" for b in pack["blockers"])
    assert any(
        b["id"] == "milestone_a_zap_nuclei_version_clamp" for b in pack["blockers"]
    )
    # Env must remain closed after readiness
    assert os.environ.get("WEBSEC_MILESTONE_A_LIVE") in (None, "", "0", "false")
    assert os.environ.get("WEBSEC_MILESTONE_B_INFER") in (None, "", "0", "false")
