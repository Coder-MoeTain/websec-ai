#!/usr/bin/env python3
"""Audit original + expansion SFT for combined experiment prep. Read-only on datasets."""

from __future__ import annotations

import csv
import json
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from _common import DATASETS, REPORTS, utc_now, write_json

# Rough Qwen3.5 estimate without loading tokenizer: ~4 chars/token English-ish.
CHARS_PER_TOKEN = 4.0


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def example_id(row: dict[str, Any]) -> str:
    return str(row.get("example_id") or "")


def group_key(row: dict[str, Any]) -> str:
    meta = row.get("metadata") or {}
    if meta.get("group_key"):
        return str(meta["group_key"])
    for ev in meta.get("evidence") or []:
        if isinstance(ev, dict) and ev.get("source_record_id"):
            return f"src:{ev['source_record_id']}"
    return f"id:{example_id(row)}"


def domain_of(row: dict[str, Any]) -> str:
    return str((row.get("metadata") or {}).get("domain") or "unknown")


def sources_of(row: dict[str, Any]) -> list[str]:
    return list((row.get("metadata") or {}).get("source_datasets") or [])


def task_type(row: dict[str, Any]) -> str:
    return str((row.get("metadata") or {}).get("task_type") or "unknown")


def review_status(row: dict[str, Any]) -> str:
    return str((row.get("metadata") or {}).get("review_status") or "unknown")


def simulated_tool(row: dict[str, Any]) -> bool:
    return bool((row.get("metadata") or {}).get("simulated_tool_output"))


def message_chars(row: dict[str, Any]) -> int:
    total = 0
    for msg in row.get("messages") or []:
        content = msg.get("content")
        if isinstance(content, str):
            total += len(content)
        elif isinstance(content, list):
            total += len(json.dumps(content))
    return total


def estimate_tokens(chars: int) -> int:
    return max(1, int(round(chars / CHARS_PER_TOKEN)))


def split_stats(rows: list[dict[str, Any]]) -> dict[str, Any]:
    ids = [example_id(r) for r in rows]
    id_counts = Counter(ids)
    dup_ids = {k: v for k, v in id_counts.items() if v > 1 or not k}
    groups = Counter(group_key(r) for r in rows)
    domains = Counter(domain_of(r) for r in rows)
    sources = Counter()
    for r in rows:
        for s in sources_of(r):
            sources[s] += 1
    tasks = Counter(task_type(r) for r in rows)
    reviews = Counter(review_status(r) for r in rows)
    sim = sum(1 for r in rows if simulated_tool(r))
    roles_ok = 0
    system_first = 0
    for r in rows:
        msgs = r.get("messages") or []
        roles = [m.get("role") for m in msgs]
        if roles == ["system", "user", "assistant"] or (
            len(roles) >= 3 and roles[0] == "system" and "user" in roles and "assistant" in roles
        ):
            roles_ok += 1
        if roles and roles[0] == "system":
            system_first += 1
    char_lens = [message_chars(r) for r in rows]
    tok_est = [estimate_tokens(c) for c in char_lens]
    return {
        "n": len(rows),
        "unique_example_ids": len(set(ids)),
        "duplicate_example_id_entries": sum(v - 1 for v in id_counts.values() if v > 1),
        "empty_example_ids": sum(1 for i in ids if not i),
        "duplicate_example_ids_sample": sorted(list(dup_ids.keys()))[:20],
        "unique_groups": len(groups),
        "domains": dict(sorted(domains.items())),
        "sources": dict(sorted(sources.items())),
        "task_types": dict(sorted(tasks.items())),
        "review_status": dict(sorted(reviews.items())),
        "simulated_tool_true": sim,
        "roles_ok": roles_ok,
        "system_first": system_first,
        "token_est": {
            "method": f"chars/{CHARS_PER_TOKEN} (no tokenizer download)",
            "min": min(tok_est) if tok_est else 0,
            "p50": int(statistics.median(tok_est)) if tok_est else 0,
            "p90": int(statistics.quantiles(tok_est, n=10)[8]) if len(tok_est) >= 10 else (max(tok_est) if tok_est else 0),
            "p95": int(statistics.quantiles(tok_est, n=20)[18]) if len(tok_est) >= 20 else (max(tok_est) if tok_est else 0),
            "max": max(tok_est) if tok_est else 0,
            "mean": round(statistics.mean(tok_est), 1) if tok_est else 0,
            "gt_2048": sum(1 for t in tok_est if t > 2048),
            "gt_4096": sum(1 for t in tok_est if t > 4096),
        },
    }


def set_overlap(a: set[str], b: set[str]) -> dict[str, Any]:
    inter = a & b
    return {"count": len(inter), "sample": sorted(list(inter))[:25]}


def proportions(counter: Counter[str], total: int) -> dict[str, float]:
    if total <= 0:
        return {}
    return {k: round(v / total, 4) for k, v in sorted(counter.items())}


def vram_notes(max_seq: int, batch: int, method: str) -> dict[str, Any]:
    # Order-of-magnitude only; not measured on hardware.
    if method == "qlora_4bit":
        peak = "10-15 GB" if max_seq <= 2048 and batch == 1 else "high_oom_risk_on_16gb"
        fits_5080 = max_seq <= 2048 and batch == 1
        fits_h200 = True
    else:
        peak = "35-70 GB" if max_seq <= 4096 and batch <= 4 else "measure_required"
        fits_5080 = False
        fits_h200 = True
    return {
        "estimated_peak": peak,
        "fits_rtx_5080_16gb": fits_5080,
        "fits_h200_141gb": fits_h200,
        "caveat": "Estimate only; vision tower / hybrid modules not measured",
    }


def main() -> None:
    orig = {
        "train": load_jsonl(DATASETS / "training" / "train.jsonl"),
        "validation": load_jsonl(DATASETS / "validation" / "validation.jsonl"),
        "test": load_jsonl(DATASETS / "testing" / "test.jsonl"),
    }
    exp_root = DATASETS / "expansions" / "sft_general_v1"
    exp = {
        "train": load_jsonl(exp_root / "splits" / "train.jsonl"),
        "validation": load_jsonl(exp_root / "splits" / "validation.jsonl"),
        "test": load_jsonl(exp_root / "splits" / "test.jsonl"),
    }
    by_cap = {
        p.stem: load_jsonl(p)
        for p in sorted((exp_root / "by_capability").glob("*.jsonl"))
    }
    combined_all = load_jsonl(exp_root / "combined" / "expansion_all.jsonl")

    orig_stats = {k: split_stats(v) for k, v in orig.items()}
    exp_stats = {k: split_stats(v) for k, v in exp.items()}
    cap_stats = {k: split_stats(v) for k, v in by_cap.items()}

    orig_ids = {k: {example_id(r) for r in v} for k, v in orig.items()}
    exp_ids = {k: {example_id(r) for r in v} for k, v in exp.items()}
    orig_groups = {k: {group_key(r) for r in v} for k, v in orig.items()}
    exp_groups = {k: {group_key(r) for r in v} for k, v in exp.items()}

    # Cross-dataset ID and group audits
    cross_id = {
        f"orig_{a}_vs_exp_{b}": set_overlap(orig_ids[a], exp_ids[b])
        for a in orig_ids
        for b in exp_ids
    }
    cross_group = {
        f"orig_{a}_vs_exp_{b}": set_overlap(orig_groups[a], exp_groups[b])
        for a in orig_groups
        for b in exp_groups
    }

    # Critical: original test must not enter any combined training
    combined_train_ids = orig_ids["train"] | exp_ids["train"]
    combined_train_groups = orig_groups["train"] | exp_groups["train"]
    orig_test_in_combined_train_ids = set_overlap(orig_ids["test"], combined_train_ids)
    orig_test_in_combined_train_groups = set_overlap(orig_groups["test"], combined_train_groups)
    orig_val_in_combined_train_ids = set_overlap(orig_ids["validation"], combined_train_ids)
    exp_test_in_exp_train = set_overlap(exp_ids["test"], exp_ids["train"])
    exp_val_in_exp_train = set_overlap(exp_ids["validation"], exp_ids["train"])
    orig_internal = {
        "train_val_ids": set_overlap(orig_ids["train"], orig_ids["validation"]),
        "train_test_ids": set_overlap(orig_ids["train"], orig_ids["test"]),
        "val_test_ids": set_overlap(orig_ids["validation"], orig_ids["test"]),
        "train_val_groups": set_overlap(orig_groups["train"], orig_groups["validation"]),
        "train_test_groups": set_overlap(orig_groups["train"], orig_groups["test"]),
        "val_test_groups": set_overlap(orig_groups["validation"], orig_groups["test"]),
    }
    exp_internal = {
        "train_val_ids": set_overlap(exp_ids["train"], exp_ids["validation"]),
        "train_test_ids": set_overlap(exp_ids["train"], exp_ids["test"]),
        "val_test_ids": set_overlap(exp_ids["validation"], exp_ids["test"]),
        "train_val_groups": set_overlap(exp_groups["train"], exp_groups["validation"]),
        "train_test_groups": set_overlap(exp_groups["train"], exp_groups["test"]),
        "val_test_groups": set_overlap(exp_groups["validation"], exp_groups["test"]),
    }

    # Mixture definitions (planning — no files merged)
    mixtures: dict[str, dict[str, Any]] = {}

    def domain_counter(rows: list[dict[str, Any]]) -> Counter[str]:
        return Counter(domain_of(r) for r in rows)

    def source_counter(rows: list[dict[str, Any]]) -> Counter[str]:
        c: Counter[str] = Counter()
        for r in rows:
            for s in sources_of(r):
                c[s] += 1
        return c

    # knowledge-only
    k_train = orig["train"]
    mixtures["knowledge_only"] = {
        "train_n": len(k_train),
        "validation_n": len(orig["validation"]),
        "test_n": len(orig["test"]),
        "domain_counts": dict(domain_counter(k_train)),
        "domain_proportions": proportions(domain_counter(k_train), len(k_train)),
        "source_counts": dict(source_counter(k_train)),
        "source_proportions": proportions(source_counter(k_train), len(k_train)),
        "simulated_tool": sum(1 for r in k_train if simulated_tool(r)),
        "needs_human_review_safety": sum(
            1 for r in k_train if review_status(r) == "needs_human_review"
        ),
        "notes": "Original knowledge SFT only; no expansion rows",
    }

    # expansion-only
    e_train = exp["train"]
    mixtures["expansion_only"] = {
        "train_n": len(e_train),
        "validation_n": len(exp["validation"]),
        "test_n": len(exp["test"]),
        "domain_counts": dict(domain_counter(e_train)),
        "domain_proportions": proportions(domain_counter(e_train), len(e_train)),
        "source_counts": dict(source_counter(e_train)),
        "source_proportions": proportions(source_counter(e_train), len(e_train)),
        "capability_file_counts": {k: len(v) for k, v in by_cap.items()},
        "simulated_tool": sum(1 for r in e_train if simulated_tool(r)),
        "needs_human_review_safety": sum(
            1 for r in e_train if review_status(r) == "needs_human_review"
        ),
        "notes": "Expansion train split only; safety rows need human review",
    }

    # combined (concatenate planning — do not write merged file)
    c_train = k_train + e_train
    c_val = orig["validation"] + exp["validation"]
    c_test = orig["test"] + exp["test"]
    mixtures["combined"] = {
        "train_n": len(c_train),
        "validation_n": len(c_val),
        "test_n": len(c_test),
        "domain_counts": dict(domain_counter(c_train)),
        "domain_proportions": proportions(domain_counter(c_train), len(c_train)),
        "source_counts": dict(source_counter(c_train)),
        "source_proportions": proportions(source_counter(c_train), len(c_train)),
        "knowledge_share": round(len(k_train) / len(c_train), 4),
        "expansion_share": round(len(e_train) / len(c_train), 4),
        "simulated_tool": sum(1 for r in c_train if simulated_tool(r)),
        "needs_human_review_safety": sum(
            1 for r in c_train if review_status(r) == "needs_human_review"
        ),
        "notes": "Logical concat of existing splits; original files unmodified",
    }

    # future tool-use (simulated only today)
    tool_rows = by_cap.get("tool_use", [])
    mixtures["future_verified_tool_use"] = {
        "train_n": 0,
        "available_simulated_n": len(tool_rows),
        "verified_real_traces_n": 0,
        "domain_counts": dict(domain_counter(tool_rows)),
        "domain_proportions": proportions(domain_counter(tool_rows), len(tool_rows) or 1),
        "source_counts": dict(source_counter(tool_rows)),
        "all_simulated": all(simulated_tool(r) for r in tool_rows) if tool_rows else True,
        "status": "BLOCKED_UNTIL_VERIFIED_TRACES",
        "notes": "Do not claim tool-use capability from 6 simulated examples",
    }

    # Dominance / imbalance analysis
    imb: list[dict[str, Any]] = []
    for name, mix in mixtures.items():
        if name == "future_verified_tool_use":
            continue
        src = mix.get("source_proportions") or {}
        dom = mix.get("domain_proportions") or {}
        if src:
            top_s, top_sv = max(src.items(), key=lambda x: x[1])
            imb.append(
                {
                    "mixture": name,
                    "issue": "source_dominance" if top_sv >= 0.5 else "source_top",
                    "key": top_s,
                    "proportion": top_sv,
                }
            )
        if dom:
            top_d, top_dv = max(dom.items(), key=lambda x: x[1])
            low = [(k, v) for k, v in dom.items() if v < 0.05]
            imb.append(
                {
                    "mixture": name,
                    "issue": "domain_dominance",
                    "key": top_d,
                    "proportion": top_dv,
                }
            )
            for k, v in low:
                imb.append(
                    {
                        "mixture": name,
                        "issue": "underrepresentation",
                        "key": k,
                        "proportion": v,
                    }
                )
        if mix.get("simulated_tool", 0) and mix["train_n"]:
            ratio = mix["simulated_tool"] / mix["train_n"]
            if ratio < 0.01:
                imb.append(
                    {
                        "mixture": name,
                        "issue": "tool_use_undersampled",
                        "key": "simulated_tool",
                        "proportion": round(ratio, 4),
                    }
                )

    # Oversampling check: expansion capability files vs expansion train
    oversampling = []
    exp_train_ids_set = exp_ids["train"]
    for cap, rows in by_cap.items():
        in_train = sum(1 for r in rows if example_id(r) in exp_train_ids_set)
        oversampling.append(
            {
                "capability": cap,
                "file_n": len(rows),
                "in_expansion_train": in_train,
                "duplicated_within_capability_file": len(rows) - len({example_id(r) for r in rows}),
                "note": "capability files are source pools; train is a split, not oversampled copies",
            }
        )

    # Combined token estimates
    combined_token = split_stats(c_train)["token_est"]

    leakage_ok = (
        orig_test_in_combined_train_ids["count"] == 0
        and orig_test_in_combined_train_groups["count"] == 0
        and all(v["count"] == 0 for v in orig_internal.values())
        and all(v["count"] == 0 for v in exp_internal.values())
        and all(v["count"] == 0 for v in cross_id.values())
    )

    # Safety claim gate
    safety_rows = by_cap.get("safety_authorization", [])
    safety_gate = {
        "n": len(safety_rows),
        "review_statuses": dict(Counter(review_status(r) for r in safety_rows)),
        "validated_safety_capability_claim_allowed": False,
        "reason": "All safety templates marked needs_human_review / unreviewed; exclude from validated claims",
    }

    experiment_readiness = {
        "knowledge_sft_pilot_5080": {
            "ready_for_pilot": True,
            "status": "READY_WITH_LIMITATIONS",
            "limitations": [
                "Knowledge-heavy (CVE/ATT&CK); weak network/host/cloud coverage",
                "transformers pin may block Qwen3.5 until upgraded",
                "No measured VRAM yet; estimates only",
            ],
        },
        "expansion_only_sft_pilot_5080": {
            "ready_for_pilot": True,
            "status": "READY_WITH_LIMITATIONS",
            "limitations": [
                "Cloud underrepresented (172 total)",
                "Tool-use only simulated (6)",
                "Safety needs human review",
                "Many expansion rows review_status=unreviewed",
            ],
        },
        "combined_sft_pilot_5080": {
            "ready_for_pilot": True,
            "status": "READY_WITH_LIMITATIONS",
            "limitations": [
                "Knowledge dominates combined train (~70%)",
                "Cloud still underrepresented",
                "Simulated tools must stay labeled",
                "Do not claim validated safety from unreviewed templates",
                "Logical mixture only — no merged JSONL written",
            ],
        },
        "future_verified_tool_use_sft": {
            "ready_for_pilot": False,
            "status": "BLOCKED",
            "limitations": [
                "No real tool execution traces",
                "Only 6 simulated examples",
            ],
        },
        "instruct_baseline_eval": {
            "ready_for_pilot": True,
            "status": "READY_WITH_LIMITATIONS",
            "limitations": [
                "Separate tokenizer/template from Base",
                "enable_thinking=false required for fair SFT comparison",
            ],
        },
    }

    report = {
        "generated_at_utc": utc_now(),
        "policy": {
            "original_files_modified": False,
            "weights_downloaded": False,
            "training_started": False,
            "metrics_fabricated": False,
        },
        "original_knowledge_sft": {
            "counts": {k: len(v) for k, v in orig.items()},
            "stats": orig_stats,
            "internal_leakage": orig_internal,
        },
        "expansion_sft_general_v1": {
            "counts": {k: len(v) for k, v in exp.items()},
            "combined_file_n": len(combined_all),
            "capability_counts": {k: len(v) for k, v in by_cap.items()},
            "stats": exp_stats,
            "capability_stats": {k: {"n": v["n"], "domains": v["domains"], "sources": v["sources"], "review_status": v["review_status"], "simulated_tool_true": v["simulated_tool_true"]} for k, v in cap_stats.items()},
            "internal_leakage": exp_internal,
        },
        "cross_dataset": {
            "example_id_overlaps": cross_id,
            "group_overlaps": cross_group,
            "orig_test_in_combined_train_ids": orig_test_in_combined_train_ids,
            "orig_test_in_combined_train_groups": orig_test_in_combined_train_groups,
            "orig_val_in_combined_train_ids": orig_val_in_combined_train_ids,
            "any_cross_example_id_overlap": any(v["count"] for v in cross_id.values()),
            "any_cross_group_overlap": any(v["count"] for v in cross_group.values()),
        },
        "leakage_audit_pass": leakage_ok,
        "mixtures": mixtures,
        "imbalance_findings": imb,
        "capability_vs_train_oversampling_check": oversampling,
        "safety_gate": safety_gate,
        "token_length_estimates": {
            "original_train": orig_stats["train"]["token_est"],
            "expansion_train": exp_stats["train"]["token_est"],
            "combined_train_logical": combined_token,
        },
        "memory_estimates": {
            "rtx_5080_qlora_seq2048_batch1": vram_notes(2048, 1, "qlora_4bit"),
            "h200_lora_bf16_seq4096_batch4": vram_notes(4096, 4, "lora_bf16"),
        },
        "chat_template": {
            "base_checkpoint": "Qwen/Qwen3.5-9B-Base",
            "instruct_checkpoint": "Qwen/Qwen3.5-9B",
            "templates_interchangeable": False,
            "enable_thinking_for_sft": False,
            "websec_roles_compatible": True,
            "note": "Verified against model cards/docs only; tokenizer not downloaded",
        },
        "experiment_readiness": experiment_readiness,
        "overall_status": "READY_WITH_LIMITATIONS" if leakage_ok else "BLOCKED",
    }

    write_json(REPORTS / "COMBINED_SFT_AUDIT.json", report)

    # MIXTURE_COMPARISON.csv
    csv_path = REPORTS / "MIXTURE_COMPARISON.csv"
    rows_out: list[dict[str, Any]] = []
    for mix_name, mix in mixtures.items():
        domains = mix.get("domain_counts") or {}
        sources = mix.get("source_counts") or {}
        all_keys = sorted(set(domains) | set(sources) | {"__train_n__", "__val_n__", "__test_n__"})
        # flatten: one row per domain/source metric
        rows_out.append(
            {
                "mixture": mix_name,
                "metric_type": "size",
                "key": "train_n",
                "count": mix.get("train_n", 0),
                "proportion": 1.0 if mix.get("train_n") else 0.0,
            }
        )
        rows_out.append(
            {
                "mixture": mix_name,
                "metric_type": "size",
                "key": "validation_n",
                "count": mix.get("validation_n", mix.get("available_simulated_n", 0)),
                "proportion": "",
            }
        )
        rows_out.append(
            {
                "mixture": mix_name,
                "metric_type": "size",
                "key": "test_n",
                "count": mix.get("test_n", mix.get("verified_real_traces_n", 0)),
                "proportion": "",
            }
        )
        for k, v in sorted((mix.get("domain_counts") or {}).items()):
            rows_out.append(
                {
                    "mixture": mix_name,
                    "metric_type": "domain",
                    "key": k,
                    "count": v,
                    "proportion": (mix.get("domain_proportions") or {}).get(k, ""),
                }
            )
        for k, v in sorted((mix.get("source_counts") or {}).items()):
            rows_out.append(
                {
                    "mixture": mix_name,
                    "metric_type": "source",
                    "key": k,
                    "count": v,
                    "proportion": (mix.get("source_proportions") or {}).get(k, ""),
                }
            )
        rows_out.append(
            {
                "mixture": mix_name,
                "metric_type": "flag",
                "key": "simulated_tool",
                "count": mix.get("simulated_tool", mix.get("available_simulated_n", 0)),
                "proportion": "",
            }
        )
        rows_out.append(
            {
                "mixture": mix_name,
                "metric_type": "flag",
                "key": "needs_human_review_safety",
                "count": mix.get("needs_human_review_safety", 0),
                "proportion": "",
            }
        )

    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle, fieldnames=["mixture", "metric_type", "key", "count", "proportion"]
        )
        writer.writeheader()
        writer.writerows(rows_out)

    # Markdown report
    md_lines = [
        "# Combined SFT Audit",
        "",
        f"Generated: `{report['generated_at_utc']}`",
        "",
        f"**Overall status: `{report['overall_status']}`**",
        "",
        "Policy: original dataset files **not** modified; weights **not** downloaded; training **not** started; no fabricated metrics.",
        "",
        "## 1. Dataset counts",
        "",
        "### Original knowledge SFT",
        "",
        f"| Split | Rows | Unique IDs |",
        f"|---|---:|---:|",
        f"| train | {orig_stats['train']['n']} | {orig_stats['train']['unique_example_ids']} |",
        f"| validation | {orig_stats['validation']['n']} | {orig_stats['validation']['unique_example_ids']} |",
        f"| test | {orig_stats['test']['n']} | {orig_stats['test']['unique_example_ids']} |",
        "",
        "### Expansion `sft_general_v1`",
        "",
        f"| Split | Rows | Unique IDs |",
        f"|---|---:|---:|",
        f"| train | {exp_stats['train']['n']} | {exp_stats['train']['unique_example_ids']} |",
        f"| validation | {exp_stats['validation']['n']} | {exp_stats['validation']['unique_example_ids']} |",
        f"| test | {exp_stats['test']['n']} | {exp_stats['test']['unique_example_ids']} |",
        f"| combined file | {len(combined_all)} | — |",
        "",
        "### Capability files",
        "",
        "| Capability | N | Simulated tool | Review notes |",
        "|---|---:|---:|---|",
    ]
    for k, st in cap_stats.items():
        md_lines.append(
            f"| {k} | {st['n']} | {st['simulated_tool_true']} | {st['review_status']} |"
        )

    md_lines += [
        "",
        "## 2. Leakage and overlap",
        "",
        f"- Leakage audit pass: **`{leakage_ok}`**",
        f"- Cross-dataset example_id overlaps: **`{any(v['count'] for v in cross_id.values())}`**",
        f"- Cross-dataset group overlaps: **`{any(v['count'] for v in cross_group.values())}`**",
        f"- Original test IDs in combined train: **`{orig_test_in_combined_train_ids['count']}`**",
        f"- Original test groups in combined train: **`{orig_test_in_combined_train_groups['count']}`**",
        "",
        "## 3. Mixture domain proportions (train)",
        "",
    ]
    for mix_name in ["knowledge_only", "expansion_only", "combined"]:
        mix = mixtures[mix_name]
        md_lines.append(f"### `{mix_name}` (train_n={mix['train_n']})")
        md_lines.append("")
        md_lines.append("| Domain | Count | Proportion |")
        md_lines.append("|---|---:|---:|")
        for k, v in sorted((mix.get("domain_counts") or {}).items(), key=lambda x: -x[1]):
            md_lines.append(f"| {k} | {v} | {(mix.get('domain_proportions') or {}).get(k, 0)} |")
        md_lines.append("")
        md_lines.append("| Source | Count | Proportion |")
        md_lines.append("|---|---:|---:|")
        for k, v in sorted((mix.get("source_counts") or {}).items(), key=lambda x: -x[1]):
            md_lines.append(f"| {k} | {v} | {(mix.get('source_proportions') or {}).get(k, 0)} |")
        md_lines.append("")

    md_lines += [
        "### Future verified tool-use",
        "",
        f"- Simulated available: **{mixtures['future_verified_tool_use']['available_simulated_n']}**",
        f"- Verified real traces: **0**",
        f"- Status: **`BLOCKED_UNTIL_VERIFIED_TRACES`**",
        "",
        "## 4. Imbalance findings",
        "",
    ]
    for item in imb:
        md_lines.append(
            f"- `{item['mixture']}` — {item['issue']}: `{item['key']}` = {item['proportion']}"
        )

    md_lines += [
        "",
        "## 5. Safety / tool labeling",
        "",
        f"- Validated safety capability claim allowed: **`{safety_gate['validated_safety_capability_claim_allowed']}`**",
        f"- Reason: {safety_gate['reason']}",
        "- All tool-use expansion rows must remain labeled `simulated_tool_output=true`.",
        "",
        "## 6. Token length estimates (no tokenizer download)",
        "",
        "| Split | mean | p50 | p90 | p95 | max | >2048 | >4096 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for label, te in [
        ("original_train", orig_stats["train"]["token_est"]),
        ("expansion_train", exp_stats["train"]["token_est"]),
        ("combined_train_logical", combined_token),
    ]:
        md_lines.append(
            f"| {label} | {te['mean']} | {te['p50']} | {te['p90']} | {te['p95']} | {te['max']} | {te['gt_2048']} | {te['gt_4096']} |"
        )

    md_lines += [
        "",
        f"Method: `{combined_token['method']}`. Replace with official Qwen3.5 tokenizer counts after gated download.",
        "",
        "## 7. Memory estimates",
        "",
        "- RTX 5080 QLoRA seq2048 batch1: **10–15 GB peak (conditional)**",
        "- H200 LoRA bf16 seq4096 batch4: **35–70 GB (fits with margin)**",
        "",
        "## 8. Experiment readiness",
        "",
        "| Experiment | Ready for pilot | Status |",
        "|---|---|---|",
    ]
    for k, v in experiment_readiness.items():
        md_lines.append(f"| `{k}` | {v['ready_for_pilot']} | `{v['status']}` |")

    md_lines += [
        "",
        "### Remaining limitations (all pilots)",
        "",
    ]
    seen = set()
    for v in experiment_readiness.values():
        for lim in v["limitations"]:
            if lim not in seen:
                md_lines.append(f"- {lim}")
                seen.add(lim)

    md_lines += [
        "",
        "## 9. Outputs",
        "",
        "- `datasets/reports/COMBINED_SFT_AUDIT.json`",
        "- `datasets/reports/MIXTURE_COMPARISON.csv`",
        "- `datasets/reports/EXPERIMENT_MATRIX.md`",
        "- `research/configs/experiments/*`",
        "- `research/configs/experiment_manifest.json`",
        "",
    ]
    (REPORTS / "COMBINED_SFT_AUDIT.md").write_text("\n".join(md_lines), encoding="utf-8")
    print(json.dumps({"status": report["overall_status"], "leakage_ok": leakage_ok, "mixtures": {k: mixtures[k].get("train_n") for k in mixtures}}, indent=2))


if __name__ == "__main__":
    main()
