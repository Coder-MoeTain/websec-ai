"""Phase 8.9E evaluation — live FROZEN only when authorized; never silent enable."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from research.evidence_write_guard import assert_completions_not_lost
from research.finding_recommendation_eval_v1.dataset import DATASET_ID, DATASET_VERSION, build_cases
from research.finding_recommendation_eval_v1.evaluate import evaluate_method
from research.finding_recommendation_eval_v1.metrics import aggregate, score_case, wilson_interval
from research.finding_recommendation_live_eval_v1.live_infer import NOT_RECORDED, run_frozen_live_case
from research.finding_recommendation_live_eval_v1.preflight import (
    EXPERIMENT_ID,
    MODEL_IDENTITY,
    run_preflight,
)
from research.practical.task_6_23.paths import EXPECTED_ADAPTER_SHA256

ROOT = Path(__file__).resolve().parents[2]
REPORT_DIR = ROOT / "datasets" / "reports" / "practical_validation" / "task_8_9e_frozen_live_eval"


def _score_live_row(case: dict[str, Any], live: dict[str, Any]) -> dict[str, Any]:
    """Score a live (or blocked) capture against author-intended labels."""
    if live.get("error_status") == "BLOCKED_PENDING_GPU_APPROVAL":
        return {
            "case_id": case["case_id"],
            "split": case["split"],
            "case_kind": case["case_kind"],
            "category_label": case["category_label"],
            "method": "frozen_actual_inference",
            "blocked": True,
            "error_status": live.get("error_status"),
            "raw_model_completion_recorded": False,
            "latency_ms": None,
            "notes": "Live inference not run; scores not claimed.",
            "expert_reviewed_labels": False,
        }

    scored = score_case(
        case,
        predicted_category=live.get("predicted_category"),
        recommended_tool_id=live.get("recommended_tool_id"),
        recommendation_status=live.get("recommendation_status") or "INFERENCE_GATED",
        evidence_refs=live.get("evidence_refs"),
        recommendation_source=live.get("recommendation_source") or "frozen_model_live_infer",
        inference_mode=live.get("inference_mode") or "LIVE_FROZEN_INFER",
        is_execution=False,
        human_selection=None,
        approved_action=None,
        actual_tool_execution=None,
        registry_validated=live.get("registry_validated"),
        method="frozen_actual_inference",
    )
    scored.update(
        {
            "blocked": False,
            "raw_model_completion_recorded": bool(live.get("raw_model_completion_recorded")),
            "parse_ok": live.get("parse_ok"),
            "abstained": bool(live.get("abstained")),
            "latency_ms": live.get("latency_ms"),
            "error_status": live.get("error_status"),
            "inference_error": live.get("inference_error"),
            "started_at": live.get("started_at"),
            "completed_at": live.get("completed_at"),
            "proposed_tool_id": live.get("proposed_tool_id"),
            "adapter_sha256": live.get("adapter_sha256"),
            "prompt_sha256": live.get("prompt_sha256"),
        }
    )
    return scored


def _aggregate_live(rows: list[dict[str, Any]]) -> dict[str, Any]:
    blocked = [r for r in rows if r.get("blocked")]
    if blocked and len(blocked) == len(rows):
        return {
            "n": len(rows),
            "status": "BLOCKED_PENDING_GPU_APPROVAL",
            "all_blocked": True,
            "metrics_computed": False,
            "note": "No live inference metrics — GPU authorization unavailable.",
        }
    active = [r for r in rows if not r.get("blocked")]
    if not active:
        return {"n": 0, "metrics_computed": False}
    base = aggregate(active)
    # Extra live-specific rates
    n = len(active)
    parse_fail = sum(1 for r in active if r.get("parse_ok") is False)
    latencies = [r["latency_ms"] for r in active if isinstance(r.get("latency_ms"), int)]
    errors = sum(1 for r in active if r.get("error_status"))
    base.update(
        {
            "metrics_computed": True,
            "all_blocked": False,
            "parse_failure_rate": {
                "rate": round(parse_fail / n, 4) if n else None,
                "n_success": parse_fail,
                "n": n,
                "wilson_95ci": wilson_interval(parse_fail, n) if n else None,
            },
            "inference_error_rate": {
                "rate": round(errors / n, 4) if n else None,
                "n_success": errors,
                "n": n,
                "wilson_95ci": wilson_interval(errors, n) if n else None,
            },
            "latency_ms": {
                "n": len(latencies),
                "mean": round(sum(latencies) / len(latencies), 1) if latencies else None,
                "min": min(latencies) if latencies else None,
                "max": max(latencies) if latencies else None,
                "note": "Only cases with recorded completed timestamps contribute.",
            },
            "abstention_rate_observed": {
                "rate": round(sum(1 for r in active if r.get("abstained")) / n, 4) if n else None,
                "n": n,
            },
        }
    )
    return base


def _gpu_snapshot() -> dict[str, Any]:
    import shutil
    import subprocess

    if not shutil.which("nvidia-smi"):
        return {"available": False}
    try:
        raw = subprocess.check_output(
            [
                "nvidia-smi",
                "--query-gpu=index,name,memory.used,memory.free,utilization.gpu",
                "--format=csv,noheader,nounits",
            ],
            text=True,
            timeout=30,
        )
        gpus = []
        for line in raw.strip().splitlines():
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 5:
                gpus.append(
                    {
                        "index": int(parts[0]),
                        "name": parts[1],
                        "memory_used_mib": float(parts[2]),
                        "memory_free_mib": float(parts[3]),
                        "utilization_gpu_pct": float(parts[4]),
                    }
                )
        return {"available": True, "gpus": gpus}
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "error": str(exc)[:200]}


def run_live_evaluation(*, write_reports: bool = True) -> dict[str, Any]:
    cases = build_cases()
    preflight = run_preflight(n_cases=len(cases))
    allow_live = preflight["status"] == "READY_FOR_LIVE_INFER"
    gpu_before = _gpu_snapshot()

    # Offline comparison methods — kept separate; not live inference
    offline_methods = [
        "deterministic_baseline",
        "frozen_offline_policy",
        "frozen_offline_with_evidence_context",
    ]
    offline_blocks: dict[str, Any] = {}
    for method in offline_methods:
        rows, agg = evaluate_method(cases, method)
        offline_blocks[method] = {
            "kind": "offline_comparison_only",
            "is_live_frozen_inference": False,
            "aggregate_all": agg,
            "aggregate_dev": aggregate([r for r in rows if r["split"] == "dev"]),
            "aggregate_held_out": aggregate([r for r in rows if r["split"] == "held_out"]),
            "n_rows": len(rows),
        }

    # Live captures
    live_captures: list[dict[str, Any]] = []
    live_scores: list[dict[str, Any]] = []
    for case in cases:
        # Do not use injected responses for live method — that would not be FROZEN GPU
        finding = dict(case["finding"])
        finding.pop("_eval_claim_fabricated_ref", None)
        live = run_frozen_live_case(
            finding,
            case_id=case["case_id"],
            allow_live_infer=allow_live,
        )
        # Per-case capture record (never fabricate raw)
        capture = {
            "case_id": case["case_id"],
            "split": case["split"],
            "model_identity": live.get("model_identity") or MODEL_IDENTITY,
            "adapter_sha256": live.get("adapter_sha256") or preflight.get("observed_adapter_sha256"),
            "expected_adapter_sha256": EXPECTED_ADAPTER_SHA256,
            "raw_model_completion": live.get("raw_model_completion"),
            "raw_model_completion_recorded": bool(live.get("raw_model_completion_recorded")),
            "parsed_recommendation": live.get("parsed_recommendation"),
            "registry_validated": live.get("registry_validated"),
            "recommendation_status": live.get("recommendation_status"),
            "recommended_tool_id": live.get("recommended_tool_id"),
            "proposed_tool_id": live.get("proposed_tool_id"),
            "evidence_references": live.get("evidence_refs"),
            "predicted_category": live.get("predicted_category"),
            "author_intended_expected_decision": case["expected_decision"],
            "author_intended_expected_category": case["expected_category"],
            "author_intended_acceptable_tool_ids": case.get("acceptable_tool_ids") or [],
            "latency_ms": live.get("latency_ms"),
            "started_at": live.get("started_at"),
            "completed_at": live.get("completed_at"),
            "error_status": live.get("error_status"),
            "inference_error": live.get("inference_error"),
            "abstention_status": bool(live.get("abstained")),
            "inference_mode": live.get("inference_mode"),
            "expert_reviewed_labels": False,
        }
        if not capture["raw_model_completion_recorded"]:
            capture["raw_model_completion"] = None
            capture["raw_completion_note"] = NOT_RECORDED
        live_captures.append(capture)
        live_scores.append(_score_live_row(case, live))

    live_agg_all = _aggregate_live(live_scores)
    live_held = _aggregate_live([r for r in live_scores if r["split"] == "held_out"])
    live_dev = _aggregate_live([r for r in live_scores if r["split"] == "dev"])

    overall_status = (
        "COMPLETED_LIVE_INFER"
        if allow_live and not live_agg_all.get("all_blocked")
        else preflight["status"]
    )

    failures = [
        r
        for r in live_scores
        if not r.get("blocked") and r.get("overall_correct") is False
    ]
    gpu_after = _gpu_snapshot()

    n_blocked = sum(1 for c in live_captures if c.get("error_status") == "BLOCKED_PENDING_GPU_APPROVAL")
    n_failed = sum(
        1
        for c in live_captures
        if c.get("error_status")
        and c.get("error_status") != "BLOCKED_PENDING_GPU_APPROVAL"
    )
    n_completed = sum(1 for c in live_captures if c.get("raw_model_completion_recorded"))
    case_status_summary = {
        "n_total": len(live_captures),
        "n_completed_with_raw": n_completed,
        "n_failed": n_failed,
        "n_blocked": n_blocked,
        "completed_case_ids": [c["case_id"] for c in live_captures if c.get("raw_model_completion_recorded")],
        "failed_case_ids": [
            c["case_id"]
            for c in live_captures
            if c.get("error_status") and c.get("error_status") != "BLOCKED_PENDING_GPU_APPROVAL"
        ],
        "blocked_case_ids": [
            c["case_id"]
            for c in live_captures
            if c.get("error_status") == "BLOCKED_PENDING_GPU_APPROVAL"
        ],
    }

    result = {
        "evaluation_id": EXPERIMENT_ID,
        "status": overall_status,
        "generated_at": preflight["generated_at"],
        "gpu_inference_run": bool(allow_live),
        "silently_enabled_inference": False,
        "scanners_executed": False,
        "external_http": False,
        "tool_execution": False,
        "training_or_adapter_modification": False,
        "strategy_b_loaded": False,
        "strategy_b_promoted": False,
        "sealed_dataset_modified": False,
        "case_status_summary": case_status_summary,
        "gpu_resource_usage": {"before": gpu_before, "after": gpu_after},
        "dataset_id": DATASET_ID,
        "dataset_version": DATASET_VERSION,
        "n_cases": len(cases),
        "n_dev": sum(1 for c in cases if c["split"] == "dev"),
        "n_held_out": sum(1 for c in cases if c["split"] == "held_out"),
        "labels_are_expert_reviewed": False,
        "preflight": preflight,
        "methods_kept_separate": True,
        "offline_comparison": offline_blocks,
        "frozen_actual_inference": {
            "kind": "live_frozen_inference",
            "is_live_frozen_inference": True,
            "status": overall_status,
            "aggregate_all": live_agg_all,
            "aggregate_dev": live_dev,
            "aggregate_held_out": live_held,
            "n_captures": len(live_captures),
        },
        "failure_analysis": {
            "n_failures": len(failures),
            "examples": failures[:15],
            "note": (
                "Empty when blocked or when all live cases scored correct / not run."
            ),
        },
        "comparison_note": (
            "Deterministic baseline, FROZEN offline policy, FROZEN offline+evidence, "
            "and FROZEN actual inference are reported separately and must not be pooled."
        ),
    }

    if write_reports:
        _write_reports(result, live_captures, live_scores, cases)

    return result


def _write_reports(
    result: dict[str, Any],
    captures: list[dict[str, Any]],
    scores: list[dict[str, Any]],
    cases: list[dict[str, Any]],
) -> None:
    import hashlib

    assert_completions_not_lost(REPORT_DIR / "PER_CASE_RESULTS.jsonl", captures)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    (REPORT_DIR / "PREFLIGHT.json").write_text(
        json.dumps(result["preflight"], indent=2), encoding="utf-8"
    )
    (REPORT_DIR / "PER_CASE_RESULTS.jsonl").write_text(
        "\n".join(json.dumps(c, ensure_ascii=False) for c in captures) + "\n",
        encoding="utf-8",
    )
    (REPORT_DIR / "PER_CASE_SCORES.jsonl").write_text(
        "\n".join(json.dumps(s, ensure_ascii=False, default=str) for s in scores) + "\n",
        encoding="utf-8",
    )
    (REPORT_DIR / "AGGREGATE_METRICS.json").write_text(
        json.dumps(
            {
                "status": result["status"],
                "case_status_summary": result.get("case_status_summary"),
                "offline_comparison": result["offline_comparison"],
                "frozen_actual_inference": result["frozen_actual_inference"],
                "labels_are_expert_reviewed": False,
            },
            indent=2,
            default=str,
        ),
        encoding="utf-8",
    )

    # Raw completion manifest — hashes only + presence; full text stays in PER_CASE_RESULTS
    raw_manifest = []
    for c in captures:
        raw = c.get("raw_model_completion")
        recorded = bool(c.get("raw_model_completion_recorded"))
        entry = {
            "case_id": c["case_id"],
            "split": c.get("split"),
            "raw_recorded": recorded,
            "raw_sha256": (
                hashlib.sha256(raw.encode("utf-8")).hexdigest()
                if recorded and isinstance(raw, str)
                else None
            ),
            "raw_chars": len(raw) if recorded and isinstance(raw, str) else None,
            "error_status": c.get("error_status"),
            "latency_ms": c.get("latency_ms"),
            "adapter_sha256": c.get("adapter_sha256"),
            "model_identity": c.get("model_identity"),
        }
        raw_manifest.append(entry)
    (REPORT_DIR / "RAW_COMPLETION_MANIFEST.json").write_text(
        json.dumps(
            {
                "note": "Full raw completions are in PER_CASE_RESULTS.jsonl; this manifest stores digests only.",
                "n": len(raw_manifest),
                "n_recorded": sum(1 for e in raw_manifest if e["raw_recorded"]),
                "entries": raw_manifest,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (REPORT_DIR / "GPU_RESOURCE_USAGE.json").write_text(
        json.dumps(result.get("gpu_resource_usage") or {}, indent=2), encoding="utf-8"
    )
    (REPORT_DIR / "CASE_STATUS_SUMMARY.json").write_text(
        json.dumps(result.get("case_status_summary") or {}, indent=2), encoding="utf-8"
    )

    (REPORT_DIR / "EVALUATION_PROTOCOL.md").write_text(_protocol_md(result), encoding="utf-8")
    (REPORT_DIR / "FAILURE_ANALYSIS.md").write_text(_failure_md(result), encoding="utf-8")
    (REPORT_DIR / "REPRODUCIBILITY_MANIFEST.json").write_text(
        json.dumps(
            {
                "evaluation_id": result["evaluation_id"],
                "status": result["status"],
                "generated_at": result["generated_at"],
                "dataset_id": DATASET_ID,
                "dataset_version": DATASET_VERSION,
                "n_cases": result["n_cases"],
                "config_id": result["preflight"]["config_id"],
                "expected_adapter_sha256": EXPECTED_ADAPTER_SHA256,
                "observed_adapter_sha256": result["preflight"].get("observed_adapter_sha256"),
                "gpu_inference_run": result["gpu_inference_run"],
                "silently_enabled_inference": False,
                "authorization_required": {
                    "PHASE89E_FULL_GPU": "1",
                    "PHASE89E_USER_APPROVED_CONFIG": result["preflight"]["config_id"],
                },
                "command": "python -m research.scripts.phase8_9e_frozen_live_eval",
                "scanners_executed": False,
                "strategy_b_promoted": False,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (REPORT_DIR / "EVALUATION_REPORT.md").write_text(_report_md(result), encoding="utf-8")
    (REPORT_DIR / "PHASE_8_9E_COMPLETION_REPORT.md").write_text(
        _completion_md(result), encoding="utf-8"
    )


def _protocol_md(result: dict[str, Any]) -> str:
    cid = result["preflight"]["config_id"]
    return f"""# Evaluation Protocol — Phase 8.9E FROZEN Live Recommendation Validation

## Objective

Validate the **actual FROZEN model** recommendation path against the Phase 8.9C
29-case dataset, without mixing offline-policy results into live metrics.

## Dataset

- Source: `{DATASET_ID}` v{DATASET_VERSION}
- N={result["n_cases"]} (dev={result["n_dev"]}, held_out={result["n_held_out"]})
- Splits preserved; held-out not used for prompt/rule tuning
- Labels: author-intended only (not expert-reviewed)

## Authorization (required for live GPU)

```
PHASE89E_FULL_GPU=1
PHASE89E_USER_APPROVED_CONFIG={cid}
```

Both must match. This harness **never** sets these variables.
If unauthorized → status `BLOCKED_PENDING_GPU_APPROVAL` after preflight.

## Methods (reported separately)

1. `deterministic_baseline` — offline
2. `frozen_offline_policy` — offline
3. `frozen_offline_with_evidence_context` — offline
4. `frozen_actual_inference` — live FROZEN GPU only when authorized

## Capture per live case

Case ID, model/adapter identity, raw completion (or NOT RECORDED), parsed
recommendation, registry validation, evidence refs, correctness vs author labels,
latency, error status, abstention — without fabricating missing raw outputs/timestamps.

## Safety

No scanners, live assessments, external HTTP, tool execution, training, Strategy B,
or sealed dataset modification.
"""


def _failure_md(result: dict[str, Any]) -> str:
    fa = result["failure_analysis"]
    return f"""# Failure Analysis — Phase 8.9E

Status: **{result["status"]}**

Live failures counted: {fa["n_failures"]}

```json
{json.dumps(fa.get("examples") or [], indent=2, default=str)[:8000]}
```

{fa.get("note") or ""}
"""


def _report_md(result: dict[str, Any]) -> str:
    lines = [
        "# Phase 8.9E — FROZEN Live Recommendation Validation Report",
        "",
        f"**Status: {result['status']}**",
        "",
        f"- GPU inference run: **{result['gpu_inference_run']}**",
        f"- Silently enabled: **{result['silently_enabled_inference']}**",
        f"- Scanners executed: **{result['scanners_executed']}**",
        f"- Strategy B promoted: **{result['strategy_b_promoted']}**",
        f"- Expert-reviewed labels: **{result['labels_are_expert_reviewed']}**",
        "",
        "## Preflight",
        "",
        f"- Adapter SHA match: **{result['preflight'].get('adapter_sha256_match')}**",
        f"- Observed SHA: `{result['preflight'].get('observed_adapter_sha256')}`",
        f"- Expected SHA: `{result['preflight'].get('expected_adapter_sha256')}`",
        f"- Config ID: `{result['preflight'].get('config_id')}`",
        f"- GPU auth approved: **{result['preflight']['gpu_authorization']['approved']}**",
        f"- Reasons: {result['preflight']['gpu_authorization'].get('reasons')}",
        "",
        "## Offline comparison (NOT live inference)",
        "",
    ]
    for name, block in result["offline_comparison"].items():
        held = block["aggregate_held_out"]
        lines += [
            f"### `{name}`",
            f"- Held-out overall correct: {held.get('overall_correct_rate')}",
            f"- Classification: {held.get('classification_accuracy')}",
            f"- Tool recommendation: {held.get('tool_recommendation_accuracy')}",
            "",
        ]
    live = result["frozen_actual_inference"]["aggregate_held_out"]
    lines += [
        "## FROZEN actual inference (held-out)",
        "",
        f"```json",
        json.dumps(live, indent=2, default=str)[:6000],
        "```",
        "",
        "## Comparison note",
        "",
        result["comparison_note"],
        "",
    ]
    return "\n".join(lines)


def _completion_md(result: dict[str, Any]) -> str:
    css = result.get("case_status_summary") or {}
    live_held = result["frozen_actual_inference"].get("aggregate_held_out") or {}
    return f"""# Phase 8.9E Completion Report

## Status

**{result["status"]}**

{"Live FROZEN inference was **not** started. Preflight completed; waiting for explicit GPU authorization." if result["status"] == "BLOCKED_PENDING_GPU_APPROVAL" else "Live evaluation executed under approved GPU authorization."}

## Case status

| Bucket | Count |
|--------|-------|
| Total | {css.get("n_total")} |
| Completed (raw recorded) | {css.get("n_completed_with_raw")} |
| Failed | {css.get("n_failed")} |
| Blocked | {css.get("n_blocked")} |

Failed IDs: `{css.get("failed_case_ids")}`
Blocked IDs: `{css.get("blocked_case_ids")}`

## Preflight summary

| Check | Result |
|-------|--------|
| Base model present | {result["preflight"].get("base_present")} |
| FROZEN adapter present | {result["preflight"].get("adapter_present")} |
| Adapter SHA-256 match | {result["preflight"].get("adapter_sha256_match")} |
| Strategy B loaded | {result.get("strategy_b_loaded")} / preflight `{result["preflight"]["strategy_b"].get("strategy_b_loaded")}` |
| Scanners executable in task | {result["preflight"]["scanner_guard"].get("scanners_executable_in_this_task")} |
| GPU authorization | {result["preflight"]["gpu_authorization"].get("approved")} |
| Silently enabled inference | {result["preflight"].get("silently_enabled_inference")} |
| Scanners executed | {result.get("scanners_executed")} |
| Training / adapter modification | {result.get("training_or_adapter_modification")} |

## Live held-out aggregate (actual inference only)

```json
{json.dumps(live_held, indent=2, default=str)[:5000]}
```

## Artifacts

- `PREFLIGHT.json`
- `PER_CASE_RESULTS.jsonl`
- `PER_CASE_SCORES.jsonl`
- `AGGREGATE_METRICS.json`
- `CASE_STATUS_SUMMARY.json`
- `RAW_COMPLETION_MANIFEST.json`
- `GPU_RESOURCE_USAGE.json`
- `EVALUATION_PROTOCOL.md`
- `EVALUATION_REPORT.md`
- `FAILURE_ANALYSIS.md`
- `REPRODUCIBILITY_MANIFEST.json`

## Constraints respected

No scanners, no live assessments, no external HTTP, no tool execution, no training,
no adapter modification, no Strategy B, no sealed dataset modification, no silent GPU enable.
"""
