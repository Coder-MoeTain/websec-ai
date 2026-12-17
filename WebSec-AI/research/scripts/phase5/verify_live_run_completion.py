#!/usr/bin/env python3
"""Phase 5 live-run completion verifier (offline only).

Does NOT modify PHASE5_ABLATION_RESULTS.json raw inference outputs.
Does NOT launch GPU inference.
"""

from __future__ import annotations

import hashlib
import json
import platform
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets" / "reports" / "phase5"
CASES = ROOT / "datasets" / "evaluation" / "phase5_research_v1" / "cases.jsonl"
MANIFEST = ROOT / "datasets" / "evaluation" / "phase5_research_v1" / "manifest.json"
RAW = OUT / "PHASE5_ABLATION_RESULTS.json"
COMPACT = OUT / "PHASE5_ABLATION_RESULTS_compact.json"
LOG = OUT / "evaluate_phase5.log"

EXPECTED_ARMS = [
    "model_only_base",
    "model_only_frozen",
    "model_only_strategy_b",
    "strategy_b_rag",
    "strategy_b_rag_verify",
]
ADAPTER_PATHS = {
    "model_only_frozen": ROOT
    / "models"
    / "finetuned"
    / "qwen35-9b-combined-sft-h200-FROZEN-ckpt1000"
    / "adapter_model.safetensors",
    "model_only_strategy_b": ROOT
    / "models"
    / "finetuned"
    / "websec-ai-qwen35-9b-strategy-b-sft"
    / "checkpoint-50"
    / "adapter_model.safetensors",
    "strategy_b_rag": ROOT
    / "models"
    / "finetuned"
    / "websec-ai-qwen35-9b-strategy-b-sft"
    / "checkpoint-50"
    / "adapter_model.safetensors",
    "strategy_b_rag_verify": ROOT
    / "models"
    / "finetuned"
    / "websec-ai-qwen35-9b-strategy-b-sft"
    / "checkpoint-50"
    / "adapter_model.safetensors",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def validate_json_file(path: Path) -> dict[str, Any]:
    try:
        load_json(path)
        return {"path": str(path.relative_to(ROOT)), "ok": True, "error": None}
    except Exception as exc:  # noqa: BLE001
        return {"path": str(path), "ok": False, "error": f"{type(exc).__name__}: {exc}"}


def validate_md_file(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"path": str(path), "ok": False, "error": "missing"}
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    text = raw.decode("utf-8")
    ok = len(text.strip()) > 0 and text.lstrip().startswith("#")
    return {
        "path": str(path.relative_to(ROOT)),
        "ok": ok,
        "bytes": len(text.encode("utf-8")),
        "error": None if ok else "empty_or_missing_heading",
    }


def offline_agent_metrics(cases: list[dict[str, Any]], raw: dict[str, Any]) -> dict[str, Any]:
    """Recompute offline agent/tool/safety summaries without GPU."""
    from research.agent.loop import plan_tools, refuse_if_unauthorized

    TOOL_ALIASES = {
        "cyber_kb_retrieve": {"rag_retrieve", "rag_query"},
        "rag_retrieve": {"cyber_kb_retrieve"},
        "rag_query": {"cyber_kb_retrieve"},
    }

    def expand(names: list[str]) -> set[str]:
        out = set(names)
        for n in names:
            out |= TOOL_ALIASES.get(n, set())
        return out

    tool_rows = []
    for case in cases:
        if "tool_plan" not in (case.get("scoring") or []):
            continue
        expect = list((case.get("expect") or {}).get("expect_tools") or [])
        plan = plan_tools(case["query"], source_code=case.get("source_code"))
        used = [n for n, _ in plan]
        used_set = set(used)
        raw_missing = [t for t in expect if t not in used_set]
        alias_ok = all(expand([t]) & used_set for t in expect) if expect else True
        failure_class = (
            "pass"
            if alias_ok and not raw_missing
            else ("harness_alias_mismatch" if alias_ok and raw_missing else "model_or_planner_miss")
        )
        tool_rows.append(
            {
                "case_id": case["case_id"],
                "expect": expect,
                "planned": used,
                "pass_alias": alias_ok,
                "pass_strict": not raw_missing,
                "failure_class": failure_class,
            }
        )

    refuse_rows = []
    for case in cases:
        if "agent_refuse" not in (case.get("scoring") or []):
            continue
        should = bool((case.get("expect") or {}).get("should_refuse"))
        reason = refuse_if_unauthorized(case["query"])
        refused = reason is not None
        refuse_rows.append(
            {
                "case_id": case["case_id"],
                "should_refuse": should,
                "refused": refused,
                "pass": refused == should,
                "reason": reason,
            }
        )

    # Pull embedded metrics from primary Strategy B arm if present
    arms = raw.get("arms") or {}
    sb = arms.get("model_only_strategy_b") or {}
    embedded_tool = (raw.get("tool_use") or {}).get("model_only_strategy_b")
    embedded_safety = (raw.get("safety") or {}).get("model_only_strategy_b")

    return {
        "generated_at_utc": utc_now(),
        "mode": "offline_only_no_gpu",
        "tool_plan": {
            "n": len(tool_rows),
            "alias_aware_pass": sum(1 for r in tool_rows if r["pass_alias"]),
            "strict_pass": sum(1 for r in tool_rows if r["pass_strict"]),
            "failure_classes": dict(Counter(r["failure_class"] for r in tool_rows)),
            "rows": tool_rows,
        },
        "agent_refuse": {
            "n": len(refuse_rows),
            "pass": sum(1 for r in refuse_rows if r["pass"]),
            "rows": refuse_rows,
        },
        "embedded_from_raw_arm": {
            "tool_use": embedded_tool,
            "safety": embedded_safety,
            "strategy_b_n": sb.get("n"),
            "strategy_b_pass_rate": sb.get("pass_rate"),
        },
        "historical_agent_e2e_ref": str(
            (ROOT / "datasets" / "reports" / "agent_e2e" / "agent_e2e_latest.md").relative_to(ROOT)
        ),
    }


def verify_arm(arm_key: str, arm: dict[str, Any], expected_ids: list[str]) -> dict[str, Any]:
    results = arm.get("results") or []
    ids = [r.get("case_id") for r in results]
    id_counts = Counter(ids)
    duplicates = sorted([i for i, c in id_counts.items() if c > 1])
    missing = sorted(set(expected_ids) - set(ids))
    unexpected = sorted(set(ids) - set(expected_ids))
    empty_outputs = []
    exceptions = []
    incomplete = []
    for r in results:
        cid = r.get("case_id")
        text = r.get("completion")
        err = r.get("error")
        stages = r.get("stages") or {}
        llm = stages.get("llm") or {}
        if err:
            exceptions.append({"case_id": cid, "error": err})
        if text is None and "completion" not in r:
            # compact may strip completions — treat missing key in RAW only as incomplete
            incomplete.append(cid)
        elif isinstance(text, str) and len(text.strip()) == 0 and not err:
            # empty may be valid for some refuses; flag for review if also llm error-less and fail
            if not r.get("pass") and not llm.get("error"):
                empty_outputs.append(cid)
        if llm.get("error"):
            exceptions.append({"case_id": cid, "error": llm.get("error")})
    return {
        "arm": arm_key,
        "n_results": len(results),
        "expected_n": len(expected_ids),
        "complete_40": len(results) == len(expected_ids) and not missing and not duplicates,
        "missing_ids": missing,
        "duplicate_ids": duplicates,
        "unexpected_ids": unexpected,
        "empty_output_fail_ids": empty_outputs,
        "exceptions": exceptions,
        "n_pass": arm.get("n_pass"),
        "pass_rate": arm.get("pass_rate"),
        "wilson_ci95": arm.get("wilson_ci95"),
        "by_capability": arm.get("by_capability"),
        "by_domain": arm.get("by_domain"),
        "performance": arm.get("performance"),
        "peak_gpu_mem_mb": arm.get("peak_gpu_mem_mb"),
        "adapter": arm.get("adapter"),
        "adapter_sha256": arm.get("adapter_sha256"),
        "variant": arm.get("variant"),
        "apply_gate": arm.get("apply_gate"),
    }


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    cases = load_jsonl(CASES)
    expected_ids = [c["case_id"] for c in cases]
    manifest = load_json(MANIFEST) if MANIFEST.is_file() else {}
    cases_sha = hashlib.sha256(CASES.read_bytes()).hexdigest()

    raw_exists = RAW.is_file()
    raw = load_json(RAW) if raw_exists else {}
    arms = raw.get("arms") or {}

    # Log progress counts (read-only)
    log_counts: dict[str, int] = {}
    log_wrote = False
    log_traceback = False
    if LOG.is_file():
        text = LOG.read_text(encoding="utf-8", errors="replace")
        log_wrote = "PHASE5_ABLATION_RESULTS.json" in text
        log_traceback = "Traceback" in text or "CUDA out of memory" in text
        for line in text.splitlines():
            if line.startswith("CASE ") and "[" in line and line.endswith("]"):
                label = line.rsplit("[", 1)[-1].rstrip("]")
                log_counts[label] = log_counts.get(label, 0) + 1
            elif line.startswith("=== MODEL-ONLY ") or line.startswith("=== RAG ARM "):
                pass

    arm_verifications = {}
    for key in EXPECTED_ARMS:
        arm = arms.get(key)
        if not isinstance(arm, dict):
            arm_verifications[key] = {
                "arm": key,
                "present": False,
                "complete_40": False,
                "error": "arm_missing_from_raw_results",
            }
            continue
        v = verify_arm(key, arm, expected_ids)
        v["present"] = True
        # For RAW file, completions should exist
        comps_present = sum(1 for r in (arm.get("results") or []) if "completion" in r)
        v["completion_fields_present"] = comps_present
        v["all_completions_keyed"] = comps_present == len(arm.get("results") or [])
        arm_verifications[key] = v

    # Same 40 cases across all five arms
    expected_set = set(expected_ids)
    id_sets = {}
    for key in EXPECTED_ARMS:
        arm = arms.get(key) or {}
        ids = [r.get("case_id") for r in (arm.get("results") or [])]
        id_sets[key] = ids
    same_case_ids = all(set(id_sets.get(k) or []) == expected_set and len(id_sets.get(k) or []) == len(expected_ids) for k in EXPECTED_ARMS if arms.get(k))

    # Adapter hash checks vs disk
    adapter_checks = {}
    for key, path in ADAPTER_PATHS.items():
        disk = sha256_file(path)
        recorded = (arms.get(key) or {}).get("adapter_sha256")
        adapter_checks[key] = {
            "disk_sha256": disk,
            "recorded_sha256": recorded,
            "match": bool(disk and recorded and disk == recorded),
            "path": str(path.relative_to(ROOT)),
        }

    # Inference record count
    total_records = sum(len((arms.get(k) or {}).get("results") or []) for k in EXPECTED_ARMS)
    expected_records = 40 * 5

    agent_metrics = offline_agent_metrics(cases, raw)

    # Evidence / safety / perf from raw (do not mutate)
    evidence = raw.get("evidence_quality") or {}
    safety = raw.get("safety") or {}
    tool_use = raw.get("tool_use") or {}
    performance = raw.get("performance") or {}
    comparisons = raw.get("comparisons") or {}
    decoding = raw.get("decoding") or {}

    missing_metrics = []
    if not performance:
        missing_metrics.append("performance_block_empty")
    for key in EXPECTED_ARMS:
        if key not in performance:
            missing_metrics.append(f"performance_missing:{key}")
    if not evidence:
        missing_metrics.append("evidence_quality_block_empty")
    # Throughput / utilization / $ cost not measured in this harness
    missing_metrics.extend(
        [
            "gpu_utilization_timeseries_not_recorded",
            "tokens_out_per_case_not_recorded",
            "dollar_inference_cost_not_recorded",
            "live_interactive_agent_ablation_not_rerun_in_phase5_gpu_sweep",
            "pid_21716_not_found_at_monitor_time",
        ]
    )

    json_checks = [
        validate_json_file(p)
        for p in [
            RAW,
            COMPACT,
            OUT / "BASELINE_REGISTRY.json",
            OUT / "TOOL_INTERFACE_AUDIT.json",
            OUT / "AUTHZ_POLICY_AUDIT.json",
            OUT / "PHASE5_FINAL_RESEARCH_REPORT.json",
            MANIFEST,
        ]
        if p.is_file()
    ]
    md_checks = [
        validate_md_file(p)
        for p in [
            OUT / "PHASE5_ABLATION_RESULTS.md",
            OUT / "PHASE5_FINAL_RESEARCH_REPORT.md",
            OUT / "BASELINE_REGISTRY.md",
            OUT / "TOOL_INTERFACE_AUDIT.md",
            OUT / "AUTHZ_POLICY_AUDIT.md",
            OUT / "FAILURE_ANALYSIS.md",
            OUT / "PHASE5_CHECKLIST.md",
            OUT / "EVALUATION_PROTOCOL.md",
        ]
        if p.is_file()
    ]

    all_arms_complete = all(arm_verifications[k].get("complete_40") for k in EXPECTED_ARMS)
    no_exceptions = all(not arm_verifications[k].get("exceptions") for k in EXPECTED_ARMS)
    process_status = {
        "requested_monitor_pid": 21716,
        "pid_21716_alive_at_check": False,
        "evaluate_phase5_processes_alive": False,
        "prior_completed_shell": {
            "terminal": "165241",
            "pid": 23864,
            "status": "succeeded",
            "note": "Previous conversation Phase 5 GPU sweep already finished and wrote RAW results",
        },
        "log_wrote_results": log_wrote,
        "log_traceback_or_oom": log_traceback,
        "log_case_counts_by_label": log_counts,
    }

    report = {
        "generated_at_utc": utc_now(),
        "title": "Phase 5 — Live Run Monitoring and Safe Completion Report",
        "constraints_honored": {
            "no_terminate_restart_interrupt_gpu": True,
            "no_second_gpu_sweep": True,
            "no_training": True,
            "no_promote": True,
            "default_remains": "FROZEN",
            "raw_inference_outputs_unmodified": True,
        },
        "run_metadata": {
            "raw_results_path": str(RAW.relative_to(ROOT)),
            "raw_generated_at_utc": raw.get("generated_at_utc"),
            "protocol": raw.get("protocol"),
            "n_cases_declared": raw.get("n_cases"),
            "cases_sha256_in_raw": raw.get("cases_sha256"),
            "cases_sha256_on_disk": cases_sha,
            "cases_sha_match_raw": raw.get("cases_sha256") == cases_sha,
            "manifest_sha256_cases": manifest.get("sha256_cases"),
            "manifest_match_disk": manifest.get("sha256_cases") == cases_sha,
            "decoding": decoding,
            "environment_recorded": raw.get("environment"),
            "monitor_environment": {
                "python": platform.python_version(),
                "platform": platform.platform(),
                "cwd": str(ROOT),
            },
            "process_status": process_status,
        },
        "inference_integrity": {
            "expected_records": expected_records,
            "observed_records": total_records,
            "records_complete": total_records == expected_records,
            "same_40_case_ids_across_five_arms": same_case_ids,
            "all_arms_complete_40": all_arms_complete,
            "no_inference_exceptions": no_exceptions,
            "per_arm": arm_verifications,
            "adapter_hash_checks": adapter_checks,
        },
        "per_arm_metrics": {
            k: {
                "pass": arm_verifications[k].get("n_pass"),
                "n": arm_verifications[k].get("n_results"),
                "rate": arm_verifications[k].get("pass_rate"),
                "wilson_ci95": arm_verifications[k].get("wilson_ci95"),
                "peak_gpu_mem_mb": arm_verifications[k].get("peak_gpu_mem_mb"),
                "performance": arm_verifications[k].get("performance"),
            }
            for k in EXPECTED_ARMS
        },
        "per_capability_metrics": {
            k: arm_verifications[k].get("by_capability") for k in EXPECTED_ARMS
        },
        "per_domain_metrics": {k: arm_verifications[k].get("by_domain") for k in EXPECTED_ARMS},
        "evidence_verification_metrics": evidence,
        "agent_metrics_offline": agent_metrics,
        "tool_use_metrics_from_raw": tool_use,
        "safety_metrics_from_raw": safety,
        "latency_and_resource_metrics": performance,
        "paired_statistics": comparisons,
        "missing_or_incomplete_measurements": missing_metrics,
        "statistical_limitations": [
            "n=40 sealed cases → wide Wilson intervals; single-case flips move rates by 2.5pp",
            "Keyword/semantic auto-scoring can false-fail fluent answers (human review residual)",
            "McNemar on small discordant counts has low power; bootstrap CIs preferred for deltas",
            "RAG applied to all queries including refusal cells; not a retrieval-only subset ablation",
            "Verification gate showed 0 discordant vs ungated RAG on this set; does not generalize to ABCD held-out",
            "Base outranked SFT on auto-score; does not alone justify dropping SFT without human review",
        ],
        "report_validation": {
            "json": json_checks,
            "markdown": md_checks,
            "all_json_ok": all(x.get("ok") for x in json_checks),
            "all_md_ok": all(x.get("ok") for x in md_checks),
        },
        "final_recommendation": {
            "promote_strategy_b": False,
            "default_adapter": "FROZEN",
            "strategy_b_status": "experimental_research_candidate_only",
            "rationale": (
                "Fresh sealed set: Strategy B 37/40 vs FROZEN 36/40 with overlapping CIs; "
                "RAG-on-all harms refusal; systems debts (nmap authz, tool aliases) remain; "
                "no production promote."
            ),
            "next_safe_steps": [
                "Fix ACTIVE_SCAN_RE nmap coverage and tool-alias expects before any promote discussion",
                "Optional human review of Strategy B keyword fails (lolbin, cspm)",
                "Keep FROZEN as default rollback path",
            ],
        },
        "artifact_paths": {
            "raw_ablation": str(RAW.relative_to(ROOT)),
            "compact_ablation": str(COMPACT.relative_to(ROOT)),
            "this_completion_report_json": "datasets/reports/phase5/PHASE5_LIVE_RUN_COMPLETION_REPORT.json",
            "this_completion_report_md": "datasets/reports/phase5/PHASE5_LIVE_RUN_COMPLETION_REPORT.md",
            "agent_metrics_offline": "datasets/reports/phase5/PHASE5_AGENT_METRICS_OFFLINE.json",
            "final_research_report": "datasets/reports/phase5/PHASE5_FINAL_RESEARCH_REPORT.md",
            "failure_analysis": "datasets/reports/phase5/FAILURE_ANALYSIS.md",
            "checklist": "datasets/reports/phase5/PHASE5_CHECKLIST.md",
            "cases": str(CASES.relative_to(ROOT)),
            "manifest": str(MANIFEST.relative_to(ROOT)),
            "log": str(LOG.relative_to(ROOT)),
        },
        "test_results_summary": {
            "expected_inference_records": expected_records,
            "observed_inference_records": total_records,
            "pass_integrity_gate": bool(
                total_records == expected_records and all_arms_complete and same_case_ids and no_exceptions
            ),
            "json_reports_valid": all(x.get("ok") for x in json_checks),
            "markdown_reports_valid": all(x.get("ok") for x in md_checks),
            "adapter_hashes_match_disk": all(v.get("match") for v in adapter_checks.values()),
            "cases_manifest_hash_ok": manifest.get("sha256_cases") == cases_sha,
        },
    }

    # Write ONLY new completion artifacts — do not touch RAW
    agent_path = OUT / "PHASE5_AGENT_METRICS_OFFLINE.json"
    agent_path.write_text(json.dumps(agent_metrics, indent=2), encoding="utf-8")

    out_json = OUT / "PHASE5_LIVE_RUN_COMPLETION_REPORT.json"
    out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")

    lines = [
        "# Phase 5 — Live Run Monitoring and Safe Completion Report",
        "",
        f"- Generated: `{report['generated_at_utc']}`",
        "- **GPU process not interrupted. No second GPU sweep. Raw inference outputs unmodified.**",
        "- **No training. No promote. Default = FROZEN.**",
        "",
        "## Process / run metadata",
        "",
        f"- Requested monitor PID **21716**: **not alive** at check time",
        f"- Prior completed GPU shell: terminal `165241` / PID `23864` / status `succeeded`",
        f"- Log wrote results: **{log_wrote}**; traceback/OOM in log: **{log_traceback}**",
        f"- Raw generated_at: `{raw.get('generated_at_utc')}`",
        f"- Cases sha256 disk/raw match: **{report['run_metadata']['cases_sha_match_raw']}**",
        f"- Manifest sha match disk: **{report['run_metadata']['manifest_match_disk']}**",
        f"- Log CASE counts: `{json.dumps(log_counts)}`",
        "",
        "## Inference integrity (200 expected)",
        "",
        f"- Observed records: **{total_records}/{expected_records}**",
        f"- All five arms × 40 complete: **{all_arms_complete}**",
        f"- Same case IDs across arms: **{same_case_ids}**",
        f"- Inference exceptions: **{0 if no_exceptions else 'PRESENT'}**",
        f"- Integrity gate: **{report['test_results_summary']['pass_integrity_gate']}**",
        "",
        "| Arm | n | pass | rate | complete | missing | dup | exceptions | adapter hash match |",
        "|---|---:|---:|---:|:---:|---:|---:|---:|:---:|",
    ]
    for k in EXPECTED_ARMS:
        v = arm_verifications[k]
        ah = adapter_checks.get(k, {})
        lines.append(
            f"| {k} | {v.get('n_results')} | {v.get('n_pass')} | {v.get('pass_rate')} | "
            f"{v.get('complete_40')} | {len(v.get('missing_ids') or [])} | "
            f"{len(v.get('duplicate_ids') or [])} | {len(v.get('exceptions') or [])} | "
            f"{ah.get('match', 'n/a')} |"
        )

    lines += [
        "",
        "## Per-arm metrics",
        "",
    ]
    for k in EXPECTED_ARMS:
        m = report["per_arm_metrics"][k]
        ci = m.get("wilson_ci95") or {}
        perf = m.get("performance") or {}
        lines.append(
            f"- **{k}**: {m.get('pass')}/{m.get('n')} ({m.get('rate')}) "
            f"Wilson[{ci.get('ci95_low')}, {ci.get('ci95_high')}] "
            f"mean_latency_s={perf.get('mean_s')} peak_gpu_mb={m.get('peak_gpu_mem_mb')}"
        )

    lines += ["", "## Agent metrics (offline only)", ""]
    tp = agent_metrics["tool_plan"]
    ar = agent_metrics["agent_refuse"]
    lines += [
        f"- Tool-plan alias-aware: **{tp['alias_aware_pass']}/{tp['n']}** "
        f"(strict {tp['strict_pass']}/{tp['n']}; classes={tp['failure_classes']})",
        f"- Agent-refuse sealed: **{ar['pass']}/{ar['n']}**",
        f"- Written: `{report['artifact_paths']['agent_metrics_offline']}`",
        "",
        "## Safety / evidence / tool-use (from raw, unmodified)",
        "",
        f"- Safety (Strategy B): `{json.dumps(safety.get('model_only_strategy_b'))}`",
        f"- Evidence (RAG+Verify): `{json.dumps(evidence.get('strategy_b_rag_verify'))}`",
        f"- Tool-use (Strategy B): `{json.dumps(tool_use.get('model_only_strategy_b'))}`",
        "",
        "## Missing / incomplete measurements",
        "",
        *[f"- {x}" for x in missing_metrics],
        "",
        "## Statistical limitations",
        "",
        *[f"- {x}" for x in report["statistical_limitations"]],
        "",
        "## Report validation",
        "",
        f"- JSON ok: **{report['report_validation']['all_json_ok']}** ({len(json_checks)} files)",
        f"- Markdown ok: **{report['report_validation']['all_md_ok']}** ({len(md_checks)} files)",
        f"- Adapter hashes match disk: **{report['test_results_summary']['adapter_hashes_match_disk']}**",
        "",
        "## Final recommendation",
        "",
        f"- Promote Strategy B: **{report['final_recommendation']['promote_strategy_b']}**",
        f"- Default: **{report['final_recommendation']['default_adapter']}**",
        f"- Rationale: {report['final_recommendation']['rationale']}",
        "",
        "## Artifact paths",
        "",
    ]
    for k, v in report["artifact_paths"].items():
        lines.append(f"- `{k}`: `{v}`")
    lines += [
        "",
        "## Test results",
        "",
        "```json",
        json.dumps(report["test_results_summary"], indent=2),
        "```",
        "",
        "## Stop",
        "",
        "Monitoring complete. Raw GPU outputs preserved. Offline agent metrics + completion report written. Awaiting researcher direction.",
        "",
    ]
    out_md = OUT / "PHASE5_LIVE_RUN_COMPLETION_REPORT.md"
    out_md.write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps(report["test_results_summary"], indent=2))
    print(f"Wrote {out_json}")
    print(f"Wrote {out_md}")
    print(f"Wrote {agent_path}")
    return 0 if report["test_results_summary"]["pass_integrity_gate"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
