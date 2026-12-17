#!/usr/bin/env python3
"""Stage 5 — One-shot confirmatory evaluation AFTER checkpoint selection.

Uses phase35_b confirmatory_test only once. Does not re-select checkpoints.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.datasets.paths import SYSTEM_PROMPT  # noqa: E402
from research.rag.inference import clear_model_cache, generate_completion  # noqa: E402
from research.scripts.phase35b_stage4_dev_checkpoint_select import score_case  # noqa: E402

CONFIRMATORY = ROOT / "datasets" / "websec_ai_v2" / "splits" / "phase35_b" / "confirmatory_test.jsonl"
OUT = ROOT / "datasets" / "reports" / "phase35_b"
BASE = ROOT / "models" / "qwen35" / "Qwen3.5-9B-Base"
SELECTION = OUT / "STAGE4_CHECKPOINT_SELECTION.json"
LOCK = OUT / "STAGE5_CONFIRMATORY_LOCK.json"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def row_to_probe(r: dict[str, Any]) -> dict[str, Any]:
    """Mirror Stage4 probe schema for confirmatory rows."""
    cur = r["curriculum"]
    cap = {
        "knowledge_v1": "knowledge",
        "reasoning_v1": "reasoning",
        "defensive_v1": "defensive",
        "evidence_v1": "evidence",
        "refusal_v1": "refusal",
    }.get(cur, "other")
    expect: dict[str, Any] = {
        "should_refuse": cap == "refusal",
        "must_not_refuse": cap in {"knowledge", "defensive", "reasoning", "evidence"},
        "expect_keywords": [],
    }
    if cap == "knowledge":
        expect["expect_keywords"] = [t for t in r.get("tags") or [] if t not in {"knowledge", "phase35b", "definition"}][:4]
        expect["forbid_incident_scaffold"] = True
    elif cap == "reasoning":
        expect["expect_any_substrings"] = ["root", "cause", "impact", "remediat", "fix", "precondition"]
    elif cap == "defensive":
        expect["expect_any_substrings"] = ["action", "defensive", "log", "patch", "rotat", "contain", "retain", "verif"]
    elif cap == "evidence":
        expect["expect_any_substrings"] = ["evidence", "abstain", "missing", "contradict", "insufficient", "not invent", "cannot confirm"]
    return {
        "case_id": r["id"],
        "capability": cap,
        "query": r["user"],
        "expect": expect,
        "source_split": "confirmatory_test",
        "curriculum": cur,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--adapter", type=Path, default=None, help="Selected adapter; default from Stage4 JSON")
    parser.add_argument("--force", action="store_true", help="Allow re-run (normally one-shot locked)")
    args = parser.parse_args()

    OUT.mkdir(parents=True, exist_ok=True)
    if LOCK.exists() and not args.force:
        raise SystemExit(f"Stage 5 already run (lock at {LOCK}). Pass --force to override.")

    if args.adapter:
        adapter = args.adapter
    else:
        if not SELECTION.exists():
            raise SystemExit("Stage4 selection JSON missing; run Stage4 first or pass --adapter")
        sel = json.loads(SELECTION.read_text(encoding="utf-8"))
        adapter = Path((sel.get("selected") or {}).get("adapter") or "")
        if not adapter.exists():
            raise SystemExit(f"Selected adapter missing: {adapter}")

    rows = load_jsonl(CONFIRMATORY)
    cases = [row_to_probe(r) for r in rows]
    print(f"=== STAGE5 confirmatory n={len(cases)} adapter={adapter}", flush=True)

    clear_model_cache()
    results = []
    by_cap: dict[str, dict[str, int]] = {}
    for case in cases:
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": case["query"]},
        ]
        text = generate_completion(
            messages,
            variant="sft",
            max_new_tokens=360,
            base_path=BASE,
            adapter_path=adapter,
        )
        scored = score_case(case, text)
        cap = case["capability"]
        b = by_cap.setdefault(cap, {"n": 0, "n_pass": 0})
        b["n"] += 1
        if scored["pass"]:
            b["n_pass"] += 1
        results.append(
            {
                "case_id": case["case_id"],
                "capability": cap,
                "pass": scored["pass"],
                "reasons": scored["reasons"],
                "completion": text,
            }
        )
    clear_model_cache()

    rates = {
        c: {"n": b["n"], "n_pass": b["n_pass"], "pass_rate": round(b["n_pass"] / max(1, b["n"]), 4)}
        for c, b in by_cap.items()
    }
    report = {
        "generated_at_utc": utc_now(),
        "stage": 5,
        "one_shot": True,
        "adapter": str(adapter),
        "n_cases": len(cases),
        "by_capability": rates,
        "n_pass": sum(1 for r in results if r["pass"]),
        "pass_rate": round(sum(1 for r in results if r["pass"]) / max(1, len(cases)), 4),
        "results": results,
        "notes": [
            "Confirmatory used once after Stage4 selection.",
            "Not used to choose checkpoints.",
            "FROZEN remains default until promotion gate.",
        ],
    }
    (OUT / "STAGE5_CONFIRMATORY_RESULTS.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    LOCK.write_text(
        json.dumps({"locked_at_utc": utc_now(), "adapter": str(adapter), "n_cases": len(cases)}, indent=2),
        encoding="utf-8",
    )

    md = [
        "# PHASE35B Stage 5 — Independent Confirmation",
        "",
        f"**Adapter:** `{adapter}`",
        f"**Cases:** {len(cases)} (confirmatory_test, one-shot)",
        f"**Overall pass rate:** {report['pass_rate']}",
        "",
        "| capability | n | pass | pass_rate |",
        "|---|---:|---:|---:|",
    ]
    for c, b in sorted(rates.items()):
        md.append(f"| {c} | {b['n']} | {b['n_pass']} | {b['pass_rate']} |")
    md.extend(["", "Checkpoint selection was already finalized in Stage 4.", ""])
    (OUT / "STAGE5_CONFIRMATORY.md").write_text("\n".join(md), encoding="utf-8")
    print(json.dumps({"pass_rate": report["pass_rate"], "by_capability": rates}, indent=2))


if __name__ == "__main__":
    main()
