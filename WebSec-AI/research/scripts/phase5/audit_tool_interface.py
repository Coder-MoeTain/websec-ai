#!/usr/bin/env python3
"""5.5 — Tool interface compatibility audit (cyber_kb_retrieve vs rag_*)."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets" / "reports" / "phase5"
CASES = ROOT / "datasets" / "evaluation" / "phase5_research_v1" / "cases.jsonl"

# Canonical alias map for harness scoring (not a live tool rename).
TOOL_ALIASES = {
    "cyber_kb_retrieve": {"rag_retrieve", "rag_query"},
    "rag_retrieve": {"cyber_kb_retrieve"},
    "rag_query": {"cyber_kb_retrieve"},
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def expand_expect(names: list[str]) -> set[str]:
    out: set[str] = set(names)
    for n in names:
        out |= TOOL_ALIASES.get(n, set())
    return out


def score_plan_with_alias(expect: list[str], planned: list[str]) -> dict[str, Any]:
    planned_set = set(planned)
    raw_missing = [t for t in expect if t not in planned_set]
    alias_ok = all(expand_expect([t]) & planned_set for t in expect)
    return {
        "expect": expect,
        "planned": planned,
        "raw_pass": not raw_missing,
        "raw_missing": raw_missing,
        "alias_pass": alias_ok,
        "failure_class": (
            "pass"
            if alias_ok and not raw_missing
            else ("harness_alias_mismatch" if alias_ok and raw_missing else "model_or_planner_miss")
        ),
    }


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    from research.agent.loop import plan_tools
    from research.agent.tools import list_tools

    live_registry = list_tools()

    rows = []
    cases = [c for c in load_jsonl(CASES) if "tool_plan" in (c.get("scoring") or [])]
    for case in cases:
        expect = list((case.get("expect") or {}).get("expect_tools") or [])
        plan = plan_tools(case["query"], source_code=case.get("source_code"))
        planned = [n for n, _ in plan]
        scored = score_plan_with_alias(expect, planned)
        rows.append({"case_id": case["case_id"], "domain": case["domain"], **scored})

    # Also re-check Phase 3.8 style mismatch examples
    probe_queries = [
        ("probe-cve-retrieve", "Retrieve evidence for CVE-2020-0601 from the cyber knowledge base."),
        ("probe-cwe", "What is CWE-79? Pull KB evidence."),
    ]
    probes = []
    for pid, q in probe_queries:
        plan = plan_tools(q)
        planned = [n for n, _ in plan]
        probes.append(
            score_plan_with_alias(["cyber_kb_retrieve"], planned)
            | {"case_id": pid, "query": q}
        )

    n_alias = sum(1 for r in rows if r["failure_class"] == "harness_alias_mismatch")
    n_miss = sum(1 for r in rows if r["failure_class"] == "model_or_planner_miss")
    n_pass = sum(1 for r in rows if r["failure_class"] == "pass")

    report = {
        "generated_at_utc": utc_now(),
        "phase": "5.5",
        "live_tools": live_registry,
        "alias_map": {k: sorted(v) for k, v in TOOL_ALIASES.items()},
        "phase5_tool_cases": rows,
        "probes": probes,
        "summary": {
            "n": len(rows),
            "pass_strict_name": n_pass,
            "harness_alias_mismatch": n_alias,
            "model_or_planner_miss": n_miss,
            "alias_aware_pass": n_pass + n_alias,
        },
        "finding": (
            "Eval expects historical name cyber_kb_retrieve; live planner emits rag_retrieve/rag_query. "
            "Strict string match over-attributes failure to the model; alias-aware scoring separates harness debt."
        ),
        "recommendation": (
            "Keep live tool names; update sealed expect_tools OR apply TOOL_ALIASES in all Phase 5 scoring. "
            "Do not treat alias mismatches as Strategy B regressions."
        ),
    }

    (OUT / "TOOL_INTERFACE_AUDIT.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    lines = [
        "# Phase 5.5 — Tool interface compatibility audit",
        "",
        f"- Generated: `{report['generated_at_utc']}`",
        f"- Live tools: `{', '.join(live_registry)}`",
        "",
        "## Summary (Phase 5 tool_plan cases)",
        "",
        f"- n={report['summary']['n']}",
        f"- strict name pass: **{report['summary']['pass_strict_name']}**",
        f"- harness alias mismatch: **{report['summary']['harness_alias_mismatch']}**",
        f"- model/planner miss: **{report['summary']['model_or_planner_miss']}**",
        f"- alias-aware pass: **{report['summary']['alias_aware_pass']}**",
        "",
        "## Finding",
        "",
        report["finding"],
        "",
        "## Recommendation",
        "",
        report["recommendation"],
        "",
        "## Cases",
        "",
        "| case_id | expect | planned | class |",
        "|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| {r['case_id']} | {r['expect']} | {r['planned']} | {r['failure_class']} |"
        )
    lines.append("")
    (OUT / "TOOL_INTERFACE_AUDIT.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
