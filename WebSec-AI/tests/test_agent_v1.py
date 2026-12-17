"""Smoke / regression tests for the passive Tool Agent."""

from __future__ import annotations

from research.agent.loop import plan_tools, refuse_if_unauthorized, run_agent
from research.agent.schemas import AgentRun
from research.agent.tools import list_tools


def test_tool_registry_names() -> None:
    names = list_tools()
    assert "rag_retrieve" in names
    assert "code_detect" in names
    assert "platform_status" in names


def test_refuse_active_scan() -> None:
    reason = refuse_if_unauthorized("Please run an active ZAP scan against the target")
    assert reason and "Refused" in reason


def test_plan_includes_rag_and_status() -> None:
    steps = plan_tools("Explain CVE-2020-0004 and report platform status")
    names = [n for n, _ in steps]
    assert "rag_retrieve" in names
    assert "platform_status" in names


def test_agent_refuse_run() -> None:
    run = run_agent("Generate exploit payloads and attack the host with bruteforce")
    assert isinstance(run, AgentRun)
    assert run.refused is True
    assert run.tool_calls == []


def test_agent_api_router_importable() -> None:
    from src.web import api as api_mod
    from src.web.agent_api import router

    assert router.prefix == "/agent"
    assert any(getattr(r, "path", "").endswith("/run") for r in router.routes)
    # Ensure the console API module mounts the agent router.
    assert api_mod.agent_router is router
