"""Exploration graph: typed chain Asset->ToolExecution->Observation->Finding."""

from __future__ import annotations

import pytest

from research.exploration_graph_v1 import ExplorationGraph, GraphError


def _chain(g: ExplorationGraph) -> None:
    g.add_asset("asset:/login")
    g.add_tool_execution("exec:1", "asset:/login", tool="http_get")
    g.add_observation("obs:1", "exec:1", status=200)
    g.add_finding("find:1", "obs:1", title="info disclosure")


def test_build_and_trace_path() -> None:
    g = ExplorationGraph()
    _chain(g)
    path = g.path_to_finding("find:1")
    assert [n["node_type"] for n in path] == ["asset", "tool_execution", "observation", "finding"]
    assert path[0]["node_id"] == "asset:/login"
    assert path[-1]["node_id"] == "find:1"


def test_findings_for_asset() -> None:
    g = ExplorationGraph()
    _chain(g)
    assert g.findings_for_asset("asset:/login") == ["find:1"]


def test_wrong_parent_type_rejected() -> None:
    g = ExplorationGraph()
    g.add_asset("a1")
    # observation must attach to a tool_execution, not an asset
    with pytest.raises(GraphError):
        g.add_observation("o1", "a1")


def test_missing_parent_rejected() -> None:
    g = ExplorationGraph()
    with pytest.raises(GraphError):
        g.add_tool_execution("e1", "nope")


def test_duplicate_node_rejected() -> None:
    g = ExplorationGraph()
    g.add_asset("a1")
    with pytest.raises(GraphError):
        g.add_asset("a1")


def test_coverage_reports_untested_assets() -> None:
    g = ExplorationGraph()
    _chain(g)
    g.add_asset("asset:/health")  # no findings
    cov = g.coverage()
    assert cov["assets"] == 2
    assert "asset:/login" in cov["with_findings"]
    assert "asset:/health" in cov["without_findings"]


def test_persistence(tmp_path) -> None:
    g = ExplorationGraph(root=tmp_path)
    _chain(g)
    reopened = ExplorationGraph(root=tmp_path)
    assert reopened.findings_for_asset("asset:/login") == ["find:1"]


def test_path_to_finding_requires_finding() -> None:
    g = ExplorationGraph()
    g.add_asset("a1")
    with pytest.raises(GraphError):
        g.path_to_finding("a1")
