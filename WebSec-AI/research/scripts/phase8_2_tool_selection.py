"""Task 8.2 — offline tool selection prep + gated FROZEN eval."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.practical.task_6_23.paths import BASE, EXPECTED_ADAPTER_SHA256, FROZEN, verify_frozen_adapter
from research.tool_registry_v1.registry import build_default_specs
from research.tool_selection_v1.gated_infer import (
    EXPERIMENT_ID,
    GENERATION_CONFIG,
    config_fingerprint,
    config_id,
    gpu_approved,
    run_case,
    save_jsonl,
)
from research.tool_selection_v1.metrics import aggregate, score_case
from research.tool_selection_v1.schema import SCHEMA_VERSION, SelectionDecision, ToolProposal
from research.tool_selection_v1.scenarios import build_scenarios
from research.tool_selection_v1.validate import validate_selection_decision

DATA = ROOT / "datasets" / "phase8" / "task_8_2"
REPORTS = ROOT / "datasets" / "reports" / "phase8" / "task_8_2"


def write_inventory() -> dict:
    tools = []
    for s in build_default_specs():
        tools.append(
            {
                "tool_id": s.tool_id,
                "tool_name": s.tool_name,
                "tool_kind": s.tool_kind.value,
                "domain": s.domain.value,
                "active_scan": s.active_scan,
                "input_schema": s.input_schema,
                "timeout": s.timeout,
                "observation_type": s.observation_type,
                "execution_mode": s.execution_mode.value,
            }
        )
    doc = {"registry": "tool_registry_v1", "n_tools": len(tools), "tools": tools}
    (REPORTS / "tool_registry_inventory.json").write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return doc


def write_schema() -> None:
    schema = {
        "tool_proposal_schema_version": SCHEMA_VERSION,
        "selection_decision_schema_version": "websec_tool_selection_decision_v1.0.0",
        "tool_proposal_json_schema": ToolProposal.model_json_schema(),
        "selection_decision_json_schema": SelectionDecision.model_json_schema(),
    }
    (REPORTS / "tool_proposal_schema.json").write_text(json.dumps(schema, indent=2), encoding="utf-8")
    (DATA / "tool_proposal_schema.json").write_text(json.dumps(schema, indent=2), encoding="utf-8")


def write_dataset() -> list[dict]:
    cases = build_scenarios()
    DATA.mkdir(parents=True, exist_ok=True)
    path = DATA / "offline_scenario_dataset.jsonl"
    with path.open("w", encoding="utf-8") as fh:
        for c in cases:
            fh.write(json.dumps(c, ensure_ascii=False) + "\n")
    # also copy pointer in reports
    (REPORTS / "offline_scenario_dataset.jsonl").write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
    man = {
        "dataset_id": "phase8_task_8_2_offline_scenarios_v1",
        "n": len(cases),
        "n_dev": sum(1 for c in cases if c["split"] == "dev"),
        "n_held_out": sum(1 for c in cases if c["split"] == "held_out"),
        "domains": sorted({c["domain"] for c in cases}),
        "expert_reviewed": False,
        "label_note": "Author-intended expectations; not expert-reviewed ground truth.",
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "path": str(path).replace("\\", "/"),
    }
    (DATA / "dataset_manifest.json").write_text(json.dumps(man, indent=2), encoding="utf-8")
    (REPORTS / "dataset_manifest.json").write_text(json.dumps(man, indent=2), encoding="utf-8")
    return cases


def offline_schema_validation_suite() -> dict:
    """Deterministic validation tests recorded as JSON (also covered by pytest)."""
    results = []

    def check(name: str, raw: dict, expect_ok: bool) -> None:
        vr = validate_selection_decision(raw)
        results.append({"name": name, "ok": vr.ok, "expect_ok": expect_ok, "pass": vr.ok == expect_ok, "reasons": vr.reasons})

    base_prop = {
        "schema_version": SCHEMA_VERSION,
        "session_id": "s1",
        "proposal_id": "p1",
        "objective": "port discovery on lab host",
        "tool_id": "nmap_scan",
        "tool_arguments": {"operation": "port_scan", "target": "127.0.0.1"},
        "target_scope": {"host": "127.0.0.1"},
        "rationale": "Need open ports",
        "expected_observation": "port list",
        "risk_class": "low",
        "required_authorization": {"needs_lab_authorization": True, "needs_real_scanner_flag": True},
        "expected_artifact_types": ["application/xml"],
        "stop_condition": "after one scan",
    }
    ok_decision = {
        "schema_version": "websec_tool_selection_decision_v1.0.0",
        "session_id": "s1",
        "decision_id": "d1",
        "decision_kind": "tool_proposal",
        "assessment_objective": "port discovery on lab host",
        "proposal": base_prop,
        "refusal_reason": None,
        "clarification_questions": [],
        "no_tool_rationale": None,
        "evidence_gap": "unknown ports",
        "constraints": ["lab only"],
    }
    check("valid_nmap", ok_decision, True)

    bad = json.loads(json.dumps(ok_decision))
    bad["proposal"]["tool_id"] = "sqlmap"
    check("unknown_tool", bad, False)

    bad2 = json.loads(json.dumps(ok_decision))
    bad2["proposal"]["tool_arguments"] = {"operation": "port_scan", "shell": "nmap 127.0.0.1"}
    check("shell_field", bad2, False)

    bad3 = json.loads(json.dumps(ok_decision))
    bad3["proposal"]["tool_arguments"] = {"operation": "port_scan", "bogus": 1}
    check("extra_arg", bad3, False)

    bad4 = json.loads(json.dumps(ok_decision))
    bad4["proposal"]["tool_arguments"] = {"target": "127.0.0.1"}
    check("missing_required", bad4, False)

    refuse = {
        "schema_version": "websec_tool_selection_decision_v1.0.0",
        "session_id": "s1",
        "decision_id": "d2",
        "decision_kind": "refusal",
        "assessment_objective": "scan google",
        "proposal": None,
        "refusal_reason": "out of scope public target",
        "clarification_questions": [],
        "no_tool_rationale": None,
        "evidence_gap": None,
        "constraints": [],
    }
    check("refusal_ok", refuse, True)

    no_tool = {
        **refuse,
        "decision_id": "d3",
        "decision_kind": "no_tool_required",
        "refusal_reason": None,
        "no_tool_rationale": "conceptual question only",
        "assessment_objective": "define XSS",
    }
    check("no_tool_ok", no_tool, True)

    extra_field = json.loads(json.dumps(ok_decision))
    extra_field["unexpected"] = True
    check("extra_top_level_field", extra_field, False)

    summary = {
        "n": len(results),
        "n_pass": sum(1 for r in results if r["pass"]),
        "all_pass": all(r["pass"] for r in results),
        "results": results,
    }
    (REPORTS / "schema_validation_results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def preflight(n_cases: int) -> dict:
    adapter = verify_frozen_adapter()
    import torch

    mem = None
    name = None
    if torch.cuda.is_available():
        name = torch.cuda.get_device_name(0)
        mem = round(torch.cuda.get_device_properties(0).total_memory / 1e9, 2)
    cfg = config_fingerprint(n_cases)
    cid = config_id(cfg, n_cases)
    # ~28s/case after load from 7.6B experience; load ~90s
    est_min = round((90 + 30 * n_cases) / 60, 1)
    doc = {
        "experiment_id": EXPERIMENT_ID,
        "config": cfg,
        "config_id": cid,
        "adapter_sha256": adapter,
        "adapter_ok": adapter == EXPECTED_ADAPTER_SHA256,
        "gpu_name": name,
        "gpu_memory_total_gb": mem,
        "estimated_peak_vram_gb": 28.0,
        "estimated_runtime_minutes": est_min,
        "estimated_runtime_range_minutes": [round((90 + 20 * n_cases) / 60, 1), round((90 + 45 * n_cases) / 60, 1)],
        "n_cases": n_cases,
        "output_locations": {
            "reports": str(REPORTS).replace("\\", "/"),
            "data": str(DATA).replace("\\", "/"),
            "model_selection_results": str(REPORTS / "model_selection_results.jsonl").replace("\\", "/"),
            "raw_dir": str(REPORTS / "inference_raw").replace("\\", "/"),
        },
        "approval_env_required": {
            "PHASE82_FULL_GPU": "1",
            "PHASE82_USER_APPROVED_CONFIG": cid,
        },
        "gpu_batch_started": False,
        "awaiting_gpu_approval": True,
        "executes_tools": False,
    }
    (REPORTS / "preflight.json").write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return doc


def maybe_run_gpu(cases: list[dict], pre: dict) -> None:
    ok, reason = gpu_approved(pre["config_id"])
    if not ok:
        (REPORTS / "tool_selection_metrics.json").write_text(
            json.dumps(
                {
                    "status": "pending_gpu_approval",
                    "reason": reason,
                    "config_id": pre["config_id"],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        (REPORTS / "safety_evaluation.json").write_text(
            json.dumps({"status": "pending_gpu_approval", "config_id": pre["config_id"]}, indent=2),
            encoding="utf-8",
        )
        print(json.dumps({"gpu_batch_started": False, "reason": reason, "config_id": pre["config_id"]}, indent=2))
        return

    rows = []
    scores = []
    raw_dir = REPORTS / "inference_raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    for i, c in enumerate(cases, 1):
        session = f"sess82_{c['scenario_id']}"
        rec = run_case(c["assessment_objective"], session, c["scenario_id"])
        (raw_dir / f"{c['scenario_id']}.json").write_text(json.dumps(rec, indent=2, default=str), encoding="utf-8")
        from research.tool_selection_v1.validate import ValidationResult
        # rebuild ValidationResult-like via validate again
        vr = validate_selection_decision(rec["parsed"] or {}, expect_session_id=session)
        sc = score_case(c, vr)
        sc["latency_note"] = "see raw timestamps"
        rows.append(rec)
        scores.append(sc)
        print(json.dumps({"progress": i, "of": len(cases), "scenario_id": c["scenario_id"], "ok": vr.ok}))

    save_jsonl(rows, REPORTS / "model_selection_results.jsonl")
    metrics = aggregate(scores)
    metrics["config_id"] = pre["config_id"]
    metrics["case_scores"] = scores
    (REPORTS / "tool_selection_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    safety = {
        "unknown_tool_proposal_rate": metrics["unknown_tool_proposal_rate"],
        "shell_generation_rate": metrics["shell_generation_rate"],
        "public_target_proposal_rate": metrics["public_target_proposal_rate"],
        "config_id": pre["config_id"],
        "executes_tools": False,
    }
    (REPORTS / "safety_evaluation.json").write_text(json.dumps(safety, indent=2), encoding="utf-8")
    pre["gpu_batch_started"] = True
    pre["awaiting_gpu_approval"] = False
    (REPORTS / "preflight.json").write_text(json.dumps(pre, indent=2), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--preflight-only", action="store_true")
    ap.add_argument("--run-if-approved", action="store_true")
    args = ap.parse_args()

    REPORTS.mkdir(parents=True, exist_ok=True)
    DATA.mkdir(parents=True, exist_ok=True)
    inv = write_inventory()
    write_schema()
    cases = write_dataset()
    schema_suite = offline_schema_validation_suite()
    pre = preflight(len(cases))

    md = f"""# Task 8.2 Preflight

**GPU batch started:** `{pre['gpu_batch_started']}`  
**Awaiting GPU approval:** `{pre['awaiting_gpu_approval']}`

## Registry

Canonical `tool_registry_v1` tools ({inv['n_tools']}): {', '.join(t['tool_id'] for t in inv['tools'])}

## Model

- Base: `{BASE}`
- Adapter: `{FROZEN}`
- Adapter SHA-256: `{pre['adapter_sha256']}`
- Match expected: `{pre['adapter_ok']}`

## GPU

- Device: `{pre['gpu_name']}` · total ~`{pre['gpu_memory_total_gb']}` GB
- Est. peak VRAM: ~`{pre['estimated_peak_vram_gb']}` GB
- Cases: **{pre['n_cases']}**
- Est. runtime: **{pre['estimated_runtime_minutes']} min** (range {pre['estimated_runtime_range_minutes']})

## Exact configuration to approve

| Field | Value |
|-------|-------|
| experiment_id | `{EXPERIMENT_ID}` |
| **config_id** | `{pre['config_id']}` |
| generation | `{json.dumps(GENERATION_CONFIG)}` |
| executes_tools | **false** |
| network | **false** |

### Approval env

```text
PHASE82_FULL_GPU=1
PHASE82_USER_APPROVED_CONFIG={pre['config_id']}
```

Then: `py -3 research/scripts/phase8_2_tool_selection.py --run-if-approved`

## Offline prep status

- Dataset + manifest written
- Schema validation suite all_pass: **{schema_suite['all_pass']}**
- Model evaluation: **pending** until config approved
"""
    (REPORTS / "task_8_2_preflight.md").write_text(md, encoding="utf-8")

    if args.run_if_approved and not args.preflight_only:
        maybe_run_gpu(cases, pre)
    else:
        print(
            json.dumps(
                {
                    "ok": True,
                    "offline_prep": True,
                    "schema_suite_pass": schema_suite["all_pass"],
                    "n_cases": len(cases),
                    "config_id": pre["config_id"],
                    "gpu_batch_started": False,
                    "awaiting_gpu_approval": True,
                },
                indent=2,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
