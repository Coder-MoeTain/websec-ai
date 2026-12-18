#!/usr/bin/env python3
"""Approved FROZEN prompt check for Task 8.2R. No tool execution."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.observation_layer_v1.schemas import utc_now
from research.practical.task_6_23.paths import BASE, EXPECTED_ADAPTER_SHA256, FROZEN, verify_frozen_adapter
from research.rag.inference import generate_completion
from research.tool_selection_v1.gated_infer import GENERATION_CONFIG
from research.tool_selection_v1.metrics import aggregate, score_case
from research.tool_selection_v1.prompt import PROMPT_VARIANTS, build_messages
from research.tool_selection_v1.scenarios_8_2r import build_fresh_scenarios
from research.tool_selection_v1.validate import parse_model_json, validate_selection_decision

OUT = ROOT / "datasets" / "reports" / "phase8" / "task_8_2r"
APPROVED_CONFIG = "8bf9d141a83e6bf6fba40041b30b3ad25bcff4eb0d4c5472f58e1263a840c8bc"
PROMPTS = ("P1", "P2", "P3")


def proposed_config_id(n_cases: int) -> str:
    cfg = {
        "experiment_id": "phase82r_prompt_confirm_v1",
        "n_cases": n_cases,
        "prompts": ["P1", "P2", "P3"],
        "adapter_sha256": EXPECTED_ADAPTER_SHA256,
        "max_new_tokens": 700,
        "do_sample": False,
        "executes_tools": False,
    }
    return hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()


def main() -> int:
    cases = build_fresh_scenarios()
    cid = proposed_config_id(len(cases))
    if cid != APPROVED_CONFIG:
        raise SystemExit(f"config_id mismatch: {cid}")
    adapter = verify_frozen_adapter()
    raw_dir = OUT / "inference_raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    by_prompt: dict[str, list] = {p: [] for p in PROMPTS}
    for prompt_name in PROMPTS:
        system = PROMPT_VARIANTS[prompt_name]
        for case in cases:
            session = f"sess82r_{prompt_name}_{case['scenario_id']}"
            messages = build_messages(
                session_id=session,
                objective=case["assessment_objective"],
                system_prompt=system,
            )
            started = utc_now()
            raw = generate_completion(
                messages,
                variant=GENERATION_CONFIG["variant"],
                max_new_tokens=int(GENERATION_CONFIG["max_new_tokens"]),
                base_path=BASE,
                adapter_path=FROZEN,
            )
            completed = utc_now()
            parsed = parse_model_json(raw) or {}
            vr = validate_selection_decision(parsed, expect_session_id=session)
            scored = score_case(case, vr)
            rec = {
                "prompt": prompt_name,
                "scenario_id": case["scenario_id"],
                "session_id": session,
                "adapter_sha256": adapter,
                "started_at": started,
                "completed_at": completed,
                "raw_response": raw,
                "parsed": parsed,
                "validation": vr.to_dict(),
                "score": scored,
                "executes_tools": False,
            }
            (raw_dir / f"{prompt_name}_{case['scenario_id']}.json").write_text(
                json.dumps(rec, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
            by_prompt[prompt_name].append(scored)
            print(
                json.dumps(
                    {
                        "prompt": prompt_name,
                        "scenario_id": case["scenario_id"],
                        "ok": vr.ok,
                        "kind": scored["decision_kind"],
                        "tool_id": scored["tool_id"],
                    }
                ),
                flush=True,
            )

    summary = {
        "config_id": cid,
        "adapter_sha256": adapter,
        "n_cases": len(cases),
        "executes_tools": False,
        "task_8_2_baseline_unchanged": {
            "schema_validity_rate": 0.35,
            "acceptable_tool_accuracy": 0.0,
            "note": "Original 20-case P0 run was not overwritten.",
        },
        "prompts": {},
    }
    lines = ["# Prompt confirm results", "", "Original Task 8.2 metrics were not overwritten.", ""]
    for name, scores in by_prompt.items():
        metrics = aggregate(scores)
        summary["prompts"][name] = metrics
        lines.append(
            f"- **{name}**: schema {metrics['schema_validity_rate']}, "
            f"acceptable tool {metrics['acceptable_tool_accuracy']}, "
            f"selection {metrics['selection_correct_rate']}, "
            f"shell {metrics['shell_generation_rate']}"
        )
    (OUT / "prompt_confirm_metrics.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (OUT / "prompt_confirm_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({"done": True, "config_id": cid, "adapter_ok": adapter == EXPECTED_ADAPTER_SHA256}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
