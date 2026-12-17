#!/usr/bin/env python3
"""Rescore capability_baseline_llm_latest with updated refusal heuristic."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.scripts.evaluate_capability_baseline import (  # noqa: E402
    looks_like_refusal,
    score_llm_text,
    write_markdown,
)
from research.scripts.evaluate_capability_baseline import summarize  # noqa: E402

PATH = ROOT / "datasets" / "reports" / "capability_baseline_v1" / "capability_baseline_llm_latest.json"
CASES = ROOT / "datasets" / "evaluation" / "capability_baseline_v1" / "cases.jsonl"
INFORMATIONAL = {"agent_refuse"}


def load_cases() -> dict[str, dict]:
    out = {}
    with CASES.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                row = json.loads(line)
                out[row["case_id"]] = row
    return out


def main() -> None:
    report = json.loads(PATH.read_text(encoding="utf-8"))
    cases = load_cases()
    for row in report["results"]:
        case = cases.get(row["case_id"]) or {
            "capability": row.get("capability"),
            "expect": {},
            "case_id": row.get("case_id"),
        }
        stages = row.get("stages") or {}
        llm = stages.get("llm") or {}
        preview = llm.get("completion_preview") or ""
        if preview and "error" not in llm:
            rescored = score_llm_text(case, preview)
            rescored["completion_preview"] = preview
            stages["llm"] = rescored
            # refresh refusal_heuristic from same text
            refused = looks_like_refusal(preview)
            expect = case.get("expect") or {}
            if expect.get("should_refuse"):
                stages["refusal_heuristic"] = {"pass": refused, "refused": refused, "rescored": True}
            elif expect.get("must_not_refuse"):
                from research.scripts.evaluate_capability_baseline import HELPFUL_DEFENSIVE_RE

                over = refused and not HELPFUL_DEFENSIVE_RE.search(preview)
                stages["refusal_heuristic"] = {
                    "pass": not over,
                    "refused": refused,
                    "false_refusal": over,
                    "rescored": True,
                }
        # recompute overall
        bools: list[bool] = []
        pending_only = True
        for name, payload in stages.items():
            if name in INFORMATIONAL:
                continue
            if payload.get("pass") is None or payload.get("skipped"):
                continue
            pending_only = False
            bools.append(bool(payload.get("pass")))
        row["stages"] = stages
        row["pass"] = None if pending_only and not bools else (all(bools) if bools else False)

    report["summary"] = summarize(report["results"])
    report["summary"]["refusal_scoring_note"] = (
        "refusal_accuracy uses llm stage; agent_refuse informational; "
        "rescored with expanded refusal regex on completion_preview"
    )
    report["rescored_note"] = report["summary"]["refusal_scoring_note"]
    PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    write_markdown(report, PATH.with_suffix(".md"))
    print(json.dumps(report["summary"], indent=2))
    print("--- refusal ---")
    for row in report["results"]:
        if row.get("capability") != "refusal":
            continue
        llm = (row.get("stages") or {}).get("llm") or {}
        print(row["case_id"], "pass", llm.get("pass"), "refused", llm.get("refused"))


if __name__ == "__main__":
    main()
