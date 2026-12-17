"""Centralized tool-name alias registry for eval harness compatibility.

Live planner/handlers use canonical ToolName values (`rag_retrieve`, `rag_query`, …).
Historical sealed expects may use `cyber_kb_retrieve` for the same retrieval intent.

Rules:
- Alias-aware scoring accepts known equivalents only.
- Strict scoring requires exact historical/canonical string match.
- Unknown aliases are rejected (never silently accepted).
- This module does not rename live TOOL_HANDLERS or add active-scan tools.
"""

from __future__ import annotations

from typing import Any

from research.agent.tools import TOOL_HANDLERS, list_tools

# Canonical live tool names (must match TOOL_HANDLERS / ToolName).
CANONICAL_LIVE_TOOLS: frozenset[str] = frozenset(TOOL_HANDLERS.keys())

# Historical / harness-only names → live canonical equivalents.
# Values are live ToolName strings; both rag_retrieve and rag_query satisfy retrieval intent.
HISTORICAL_TO_CANONICAL: dict[str, frozenset[str]] = {
    "cyber_kb_retrieve": frozenset({"rag_retrieve", "rag_query"}),
}

# Bidirectional edges for expand() scoring (alias ↔ canonical family).
ALIAS_EDGES: dict[str, frozenset[str]] = {
    "cyber_kb_retrieve": frozenset({"rag_retrieve", "rag_query"}),
    "rag_retrieve": frozenset({"cyber_kb_retrieve"}),
    "rag_query": frozenset({"cyber_kb_retrieve"}),
}

KNOWN_NAMES: frozenset[str] = frozenset(CANONICAL_LIVE_TOOLS) | frozenset(HISTORICAL_TO_CANONICAL.keys())


def is_known_name(name: str) -> bool:
    return name in KNOWN_NAMES


def resolve_to_canonical(name: str) -> list[str]:
    """Map a known name to live canonical tool name(s). Unknown → []."""
    if name in CANONICAL_LIVE_TOOLS:
        return [name]
    hist = HISTORICAL_TO_CANONICAL.get(name)
    if hist:
        return sorted(hist)
    return []


def expand_aliases(names: list[str] | set[str]) -> set[str]:
    """Expand known names by alias edges. Unknown names are kept but flagged by callers."""
    out = set(names)
    for n in list(out):
        out |= set(ALIAS_EDGES.get(n, frozenset()))
    return out


def unknown_names(names: list[str] | set[str]) -> list[str]:
    return sorted({n for n in names if not is_known_name(n)})


def score_tool_expect_vs_planned(
    expect: list[str],
    planned: list[str],
    *,
    primary: str = "alias_aware",
) -> dict[str, Any]:
    """Score expect_tools against planned tool names.

    primary:
      - "alias_aware": pass if each expect is covered via expand_aliases (default for eval)
      - "strict": pass only on exact string membership

    Always returns both pass_strict and pass_alias. Unknown expect names fail closed.
    """
    if primary not in {"alias_aware", "strict"}:
        raise ValueError(f"unsupported primary mode: {primary}")

    expect = list(expect or [])
    planned = list(planned or [])
    used = set(planned)
    unknown_expect = unknown_names(expect)
    unknown_planned = unknown_names(planned)

    if unknown_expect:
        return {
            "expect": expect,
            "planned": planned,
            "pass": False,
            "pass_strict": False,
            "pass_alias": False,
            "raw_missing": list(expect),
            "unknown_expect_aliases": unknown_expect,
            "unknown_planned_names": unknown_planned,
            "failure_class": "unknown_alias_rejected",
            "primary": primary,
        }

    raw_missing = [t for t in expect if t not in used]
    alias_ok = all(expand_aliases([t]) & used for t in expect) if expect else True
    strict_ok = not raw_missing

    if alias_ok and strict_ok:
        failure_class = "pass"
    elif alias_ok and raw_missing:
        failure_class = "harness_alias_mismatch"
    else:
        failure_class = "model_or_planner_miss"

    primary_pass = alias_ok if primary == "alias_aware" else strict_ok
    return {
        "expect": expect,
        "planned": planned,
        "pass": primary_pass,
        "pass_strict": strict_ok,
        "pass_alias": alias_ok,
        "raw_missing": raw_missing,
        "unknown_expect_aliases": [],
        "unknown_planned_names": unknown_planned,
        "failure_class": failure_class,
        "primary": primary,
    }


def registry_snapshot() -> dict[str, Any]:
    live = set(list_tools())
    return {
        "schema_version": "tool_aliases_v1",
        "canonical_live_tools": sorted(CANONICAL_LIVE_TOOLS),
        "historical_to_canonical": {k: sorted(v) for k, v in HISTORICAL_TO_CANONICAL.items()},
        "alias_edges": {k: sorted(v) for k, v in ALIAS_EDGES.items()},
        "live_eq_handlers": live == set(CANONICAL_LIVE_TOOLS),
        "note": "Eval compatibility only; does not add active-scan tools or rename handlers.",
    }
