"""Phase 7.3 tool adapters."""

from __future__ import annotations

from research.tool_registry_v1.adapters.base import ToolAdapter
from research.tool_registry_v1.adapters.echo_probe import EchoProbeAdapter
from research.tool_registry_v1.adapters.mock_fixture import MockFixtureAdapter
from research.tool_registry_v1.adapters.scanners import build_scanner_adapters


def build_adapter_map() -> dict[str, ToolAdapter]:
    adapters: dict[str, ToolAdapter] = {
        "adapter_echo_probe": EchoProbeAdapter(),
        "adapter_mock_fixture": MockFixtureAdapter(),
    }
    adapters.update(build_scanner_adapters())
    return adapters


def get_adapter(adapter_id: str | None, mapping: dict[str, ToolAdapter] | None = None) -> ToolAdapter | None:
    if not adapter_id:
        return None
    return (mapping or build_adapter_map()).get(adapter_id)
