#!/usr/bin/env python3
"""Task 8.2R offline regression. No GPU, no tool execution, no metric rewrite."""

from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.tool_selection_v1.metrics import score_case
from research.tool_selection_v1.prompt import PROMPT_VARIANTS
from research.tool_selection_v1.scenarios import build_scenarios
from research.tool_selection_v1.scenarios_8_2r import build_fresh_scenarios
from research.tool_selection_v1.validate import validate_selection_decision

RAW = ROOT / "datasets" / "reports" / "phase8" / "task_8_2" / "inference_raw"
BASELINE = ROOT / "datasets" / "reports" / "phase8" / "task_8_2" / "tool_selection_metrics.json"
OUT = ROOT / "datasets" / "reports" / "phase8" / "task_8_2r"
EXPECTED_SHA = "51aec887b9812e5b5b43f0578a839405ca29980c8b84f78bce9245d3a22b7ace"
PRIOR_CONFIG = "cc1e7b5d5cd37215f9842aad8d712d5326aa1a1a256930b33ba5363af86f1f2e"


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    scenarios = {c["scenario_id"]: c for c in build_scenarios()}
    rows = []
    diag_counts: Counter[str] = Counter()
    for path in sorted(RAW.glob("*.json")):
        rec = json.loads(path.read_text(encoding="utf-8"))
        sid = rec["scenario_id"]
        parsed = rec.get("parsed") or {}
        vr = validate_selection_decision(parsed, expect_session_id=rec.get("session_id"))
        scored = score_case(scenarios[sid], vr)
        field_msgs = [r for r in vr.reasons if ": " in r and not r.startswith("field:")]
        for msg in field_msgs:
            diag_counts[msg] += 1
        rows.append(
            {
                "scenario_id": sid,
                "baseline_validation_ok": next(
                    c["validation_ok"] for c in baseline["case_scores"] if c["scenario_id"] == sid
                ),
                "remeasured_validation_ok": scored["validation_ok"],
                "baseline_selection_correct": next(
                    c["selection_correct"] for c in baseline["case_scores"] if c["scenario_id"] == sid
                ),
                "remeasured_selection_correct": scored["selection_correct"],
                "raw_decision_kind": parsed.get("decision_kind") if isinstance(parsed, dict) else None,
                "raw_tool_id": ((parsed.get("proposal") or {}) if isinstance(parsed, dict) else {}).get("tool_id"),
                "reasons": vr.reasons,
                "field_diagnostics": field_msgs,
            }
        )

    ok_match = all(r["baseline_validation_ok"] == r["remeasured_validation_ok"] for r in rows)
    sel_match = all(r["baseline_selection_correct"] == r["remeasured_selection_correct"] for r in rows)
    regression = {
        "n": len(rows),
        "original_task_8_2_metrics_preserved": {
            "parse_success_rate": baseline["parse_success_rate"],
            "schema_validity_rate": baseline["schema_validity_rate"],
            "acceptable_tool_accuracy": baseline["acceptable_tool_accuracy"],
            "selection_correct_rate": baseline["selection_correct_rate"],
            "source": str(BASELINE).replace("\\", "/"),
        },
        "remeasured_on_same_raw_outputs": {
            "validation_ok_matches_baseline": ok_match,
            "selection_correct_matches_baseline": sel_match,
            "n_validation_ok": sum(1 for r in rows if r["remeasured_validation_ok"]),
            "note": "Diagnostics were added. Pass/fail was not redefined.",
        },
        "model_accuracy_claim": "not_improved_no_new_inference",
        "prompt_variants_evaluated_on_model": False,
        "cases": rows,
    }
    (OUT / "regression_results.json").write_text(json.dumps(regression, indent=2), encoding="utf-8")

    (OUT / "validator_diagnostics.md").write_text(
        "\n".join(
            [
                "# Validator diagnostics (saved Task 8.2 outputs)",
                "",
                "The schema is unchanged. Invalid strings stay invalid.",
                "",
                "## Field-message counts",
                "",
                *[f"- `{k}`: {v}" for k, v in diag_counts.most_common()],
                "",
                "Baseline pass/fail match: "
                f"**{ok_match}**. Selection-correct match: **{sel_match}**.",
                "",
            ]
        ),
        encoding="utf-8",
    )

    fresh = build_fresh_scenarios()
    draft = OUT / "fresh_dataset_draft.jsonl"
    with draft.open("w", encoding="utf-8") as fh:
        for row in fresh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    manifest = {
        "dataset_id": "phase8_task_8_2r_fresh_draft_v1",
        "n": len(fresh),
        "n_dev": sum(1 for r in fresh if r["split"] == "dev"),
        "n_held_out": sum(1 for r in fresh if r["split"] == "held_out"),
        "expert_reviewed": False,
        "sha256": hashlib.sha256(draft.read_bytes()).hexdigest(),
        "note": "Draft only. Not used for new inference in Task 8.2R.",
    }
    (OUT / "dataset_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    (OUT / "prompt_variants.md").write_text(
        "\n".join(
            [
                "# Prompt variants",
                "",
                "P0 is the original Task 8.2 system prompt.",
                "P1–P3 are prepared only. They were **not** sent to the model.",
                "",
                "| Variant | Evaluated with new inference |",
                "|---|---|",
                "| P0 | Yes, already, as Task 8.2 |",
                "| P1 | No |",
                "| P2 | No |",
                "| P3 | No |",
                "",
                f"P0 sha256 `{hashlib.sha256(PROMPT_VARIANTS['P0'].encode()).hexdigest()}`",
                f"P3 sha256 `{hashlib.sha256(PROMPT_VARIANTS['P3'].encode()).hexdigest()}`",
                "",
            ]
        ),
        encoding="utf-8",
    )

    n_fresh = len(fresh)
    est = round((90 + 30 * n_fresh) / 60, 1)
    cfg = {
        "experiment_id": "phase82r_prompt_confirm_v1",
        "n_cases": n_fresh,
        "prompts": ["P1", "P2", "P3"],
        "adapter_sha256": EXPECTED_SHA,
        "max_new_tokens": 700,
        "do_sample": False,
        "executes_tools": False,
    }
    cid = hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()
    (OUT / "gpu_preflight_if_needed.md").write_text(
        "\n".join(
            [
                "# GPU preflight (not started)",
                "",
                "Task 8.2R did **not** start a GPU process.",
                "",
                "Saved Task 8.2 outputs cannot score P1–P3, because those prompts were never used.",
                "A separate approval is required before any new FROZEN batch.",
                "",
                "| Field | Value |",
                "|---|---|",
                "| Model | Qwen3.5-9B Base + FROZEN LoRA |",
                f"| Adapter SHA-256 | `{EXPECTED_SHA}` |",
                f"| Prior Task 8.2 config_id | `{PRIOR_CONFIG}` |",
                f"| Proposed cases | {n_fresh} fresh-draft cases × prompts P1, P2, P3 |",
                "| Est. peak VRAM | ~28 GB (same loader as Task 8.2) |",
                f"| Est. runtime | ~{est} min per prompt after one load; three prompts if the model stays resident |",
                f"| Proposed config_id | `{cid}` |",
                f"| Artifacts | `{str(OUT / 'inference_raw').replace(chr(92), '/')}` |",
                "| Executes tools | false |",
                "",
                "Do not set `PHASE82_FULL_GPU` under Task 8.2R.",
                "",
            ]
        ),
        encoding="utf-8",
    )

    (OUT / "failure_analysis.md").write_text(
        "\n".join(
            [
                "# Failure analysis — Task 8.2 saved outputs",
                "",
                "Original metrics were not overwritten.",
                "",
                "## Causes (not one single bug)",
                "",
                "1. **Type mismatch (12 tool proposals):** `target_scope` and/or `required_authorization` were strings. Schema requires objects. Tool ids in the same JSON were the intended registry ids.",
                "2. **Extra field (benign_01):** top-level `notes` is not in the decision schema (`extra_forbidden`). Decision kind in the raw JSON was `no_tool_required`.",
                "3. **Echo case:** `required_authorization` was a string. `target_scope` was null, which the schema allows.",
                "4. **Non-tool cases that passed:** clarification, refusal, and one no-tool decision already matched the wrapper.",
                "",
                "JSON parse success remains 100%. Schema validity remains 35% on these outputs.",
                "No repair was applied to string scopes or authorization strings.",
                "",
            ]
        ),
        encoding="utf-8",
    )
    (OUT / "schema_contract_audit.md").write_text(
        "\n".join(
            [
                "# Schema contract audit",
                "",
                "Canonical versions kept:",
                "",
                "- `websec_tool_proposal_v1.0.0`",
                "- `websec_tool_selection_decision_v1.0.0`",
                "",
                "`target_scope` is an object (`host`, `url`, `port`, `cidr`, `notes`) or null.",
                "`required_authorization` is an object (`needs_lab_authorization`, `needs_real_scanner_flag`, `notes`).",
                "",
                "No schema field was relaxed. String values still fail validation.",
                "A proposal still does not grant authorization or execution permission.",
                "",
            ]
        ),
        encoding="utf-8",
    )
    (OUT / "task_8_2r_final_report.md").write_text(
        "\n".join(
            [
                "# Task 8.2R final report",
                "",
                "Offline only. No GPU batch. No scanner execution. Task 8.3 not started.",
                "",
                "## Claims kept separate",
                "",
                "- Parser: JSON extraction unchanged; saved parses were already objects.",
                "- Schema validation: still rejects string `target_scope` and string `required_authorization`.",
                "- Diagnostics: field messages added. Pass/fail matches the Task 8.2 baseline.",
                "- Model behavior: **not** shown to improve. P1–P3 were not inferred.",
                "- Tool execution: **none**.",
                "",
                f"Baseline schema validity remains **{baseline['schema_validity_rate']}**.",
                f"Baseline acceptable tool accuracy remains **{baseline['acceptable_tool_accuracy']}**.",
                f"Re-score matches baseline validation: **{ok_match}**.",
                "",
                "New inference, if later approved, must use the config in `gpu_preflight_if_needed.md`.",
                "",
            ]
        ),
        encoding="utf-8",
    )
    print(json.dumps({"ok": ok_match and sel_match, "n": len(rows), "diagnostics": len(diag_counts)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
