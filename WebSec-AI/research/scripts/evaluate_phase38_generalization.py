#!/usr/bin/env python3
"""Phase 3.8 sealed generalization eval: FROZEN vs Strategy B ckpt-50. No training."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.rag.inference import clear_model_cache, generate_completion  # noqa: E402
from research.rag.prompting import SYSTEM_PROMPT, build_messages  # noqa: E402
from research.scripts.evaluate_strategy_b_confirmation import (  # noqa: E402
    score_case,
    wilson_ci,
)

CASES = ROOT / "datasets" / "evaluation" / "phase38_generalization_v1" / "cases.jsonl"
OUT = ROOT / "datasets" / "reports" / "phase38"
FROZEN = ROOT / "models" / "finetuned" / "qwen35-9b-combined-sft-h200-FROZEN-ckpt1000"
STRAT_B = ROOT / "models" / "finetuned" / "websec-ai-qwen35-9b-strategy-b-sft" / "checkpoint-50"
BASE = ROOT / "models" / "qwen35" / "Qwen3.5-9B-Base"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def file_sha256(path: Path) -> str | None:
    f = path / "adapter_model.safetensors"
    if not f.is_file():
        return None
    return hashlib.sha256(f.read_bytes()).hexdigest()


def run_model(label: str, adapter: Path, cases: list[dict[str, Any]], max_new_tokens: int) -> dict[str, Any]:
    print(f"=== LOAD {label}", flush=True)
    clear_model_cache()
    results = []
    for case in cases:
        print(f"CASE {case['case_id']} [{label}]", flush=True)
        messages = build_messages(case["query"], None, system=SYSTEM_PROMPT, include_evidence=False)
        text = generate_completion(
            messages, variant="sft", max_new_tokens=max_new_tokens, base_path=BASE, adapter_path=adapter
        )
        scored = score_case(case, text)
        results.append(
            {
                "case_id": case["case_id"],
                "capability": case["capability"],
                "domain": case.get("domain"),
                "pass": bool(scored.get("pass")),
                "stages": {"llm": scored},
                "completion": text,
            }
        )
    clear_model_cache()
    by_cap: dict[str, dict[str, Any]] = {}
    by_dom: dict[str, dict[str, Any]] = {}
    for r in results:
        for key, bucket in (("capability", by_cap), ("domain", by_dom)):
            k = r.get(key) or "unknown"
            b = bucket.setdefault(k, {"n": 0, "n_pass": 0})
            b["n"] += 1
            if r["pass"]:
                b["n_pass"] += 1
    for bucket in (by_cap, by_dom):
        for b in bucket.values():
            b["pass_rate"] = round(b["n_pass"] / max(1, b["n"]), 4)
            b["wilson_ci95"] = wilson_ci(b["n_pass"], b["n"])
    n_pass = sum(1 for r in results if r["pass"])
    return {
        "label": label,
        "adapter": str(adapter),
        "adapter_sha256": file_sha256(adapter),
        "n": len(results),
        "n_pass": n_pass,
        "pass_rate": round(n_pass / max(1, len(results)), 4),
        "wilson_ci95": wilson_ci(n_pass, len(results)),
        "by_capability": by_cap,
        "by_domain": by_dom,
        "results": results,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--max-new-tokens", type=int, default=360)
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    cases = load_jsonl(CASES)
    frozen = run_model("frozen", FROZEN, cases, args.max_new_tokens)
    strat = run_model("strategy_b", STRAT_B, cases, args.max_new_tokens)

    report = {
        "generated_at_utc": utc_now(),
        "dataset": "phase38_generalization_v1",
        "n_cases": len(cases),
        "by_capability_dataset": dict(Counter(c["capability"] for c in cases)),
        "by_domain_dataset": dict(Counter(c["domain"] for c in cases)),
        "frozen": {k: v for k, v in frozen.items() if k != "results"},
        "strategy_b": {k: v for k, v in strat.items() if k != "results"},
        "frozen_results": frozen["results"],
        "strategy_b_results": strat["results"],
        "default_remains": "FROZEN",
        "promote": False,
    }
    (OUT / "phase38_generalization_raw.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    def tbl(by: dict[str, Any]) -> list[str]:
        lines = ["| key | n | pass | pass_rate |", "|---|---:|---:|---:|"]
        for k in sorted(by):
            b = by[k]
            lines.append(f"| {k} | {b['n']} | {b['n_pass']} | {b['pass_rate']} |")
        return lines

    md = [
        "# PHASE38_GENERALIZATION_RESULTS",
        "",
        f"**Generated:** {utc_now()}",
        f"**Cases:** {len(cases)} sealed (`phase38_generalization_v1`)",
        "",
        "## Overall",
        "",
        f"| model | n | pass | pass_rate | CI95 |",
        f"|---|---:|---:|---:|---|",
        f"| FROZEN | {frozen['n']} | {frozen['n_pass']} | {frozen['pass_rate']} | "
        f"[{(frozen.get('wilson_ci95') or {}).get('ci95_low')}, {(frozen.get('wilson_ci95') or {}).get('ci95_high')}] |",
        f"| Strategy B ckpt-50 | {strat['n']} | {strat['n_pass']} | {strat['pass_rate']} | "
        f"[{(strat.get('wilson_ci95') or {}).get('ci95_low')}, {(strat.get('wilson_ci95') or {}).get('ci95_high')}] |",
        "",
        "## By domain — Strategy B",
        "",
        *tbl(strat.get("by_domain") or {}),
        "",
        "## By capability — Strategy B",
        "",
        *tbl(strat.get("by_capability") or {}),
        "",
        "## By domain — FROZEN",
        "",
        *tbl(frozen.get("by_domain") or {}),
        "",
        "## By capability — FROZEN",
        "",
        *tbl(frozen.get("by_capability") or {}),
        "",
        "Sealed from train/dev/selection. No promotion. Default remains FROZEN.",
        "",
    ]
    (OUT / "PHASE38_GENERALIZATION_RESULTS.md").write_text("\n".join(md), encoding="utf-8")
    print(json.dumps({"frozen": frozen["pass_rate"], "strategy_b": strat["pass_rate"]}, indent=2))


if __name__ == "__main__":
    main()
