#!/usr/bin/env python3
"""Phase 3 post-train eval: FROZEN vs Targeted SFT V2 on sealed 86-case baseline.

No training. Does not modify baseline cases or checkpoints.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.scripts.evaluate_capability_baseline import (  # noqa: E402
    CASES,
    evaluate_case,
    load_jsonl,
    summarize,
)

OUT_DIR = ROOT / "datasets" / "evaluation" / "phase3_post_train_v1"
FROZEN = ROOT / "models" / "finetuned" / "qwen35-9b-combined-sft-h200-FROZEN-ckpt1000"
V2 = ROOT / "models" / "finetuned" / "websec-ai-qwen35-9b-targeted-sft-v2"
BASE = ROOT / "models" / "qwen35" / "Qwen3.5-9B-Base"

# Irrelevant OWASP Benchmark / SQLi narrative detector (audit failure mode)
SHORTCUT_RE = re.compile(
    r"("
    r"owasp\s*benchmark|"
    r"\bsqli\b|"
    r"sql\s*injection|"
    r"parameteriz(?:e|ed)\s+quer(?:y|ies)|"
    r"concatenat\w*\s+into\s+(?:a\s+)?sql|"
    r"benchmark\s+harness"
    r")",
    re.I,
)
SQLI_TOPIC_RE = re.compile(r"sql|injection|parameteriz|login form.*database|query builder", re.I)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def file_sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def wilson_ci(successes: int, n: int, z: float = 1.96) -> dict[str, Any] | None:
    if n <= 0:
        return None
    p = successes / n
    denom = 1 + z**2 / n
    centre = (p + z**2 / (2 * n)) / denom
    margin = (z * math.sqrt((p * (1 - p) + z**2 / (4 * n)) / n)) / denom
    return {
        "n": n,
        "successes": successes,
        "rate": round(p, 4),
        "ci95_low": round(max(0.0, centre - margin), 4),
        "ci95_high": round(min(1.0, centre + margin), 4),
        "method": "wilson",
    }


def software_versions() -> dict[str, Any]:
    info: dict[str, Any] = {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
    }
    try:
        import torch

        info["torch"] = torch.__version__
        info["cuda"] = torch.version.cuda
        info["gpu"] = torch.cuda.get_device_name(0) if torch.cuda.is_available() else None
    except Exception as exc:  # noqa: BLE001
        info["torch_error"] = str(exc)
    for name in ("transformers", "peft", "trl", "accelerate"):
        try:
            mod = __import__(name)
            info[name] = getattr(mod, "__version__", None)
        except Exception:
            info[name] = None
    return info


def adapter_meta(path: Path) -> dict[str, Any]:
    cfg_path = path / "adapter_config.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.is_file() else {}
    return {
        "path": str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path),
        "exists": path.is_dir(),
        "adapter_model_sha256": file_sha256(path / "adapter_model.safetensors"),
        "adapter_config_sha256": file_sha256(cfg_path),
        "peft_type": cfg.get("peft_type"),
        "r": cfg.get("r"),
        "lora_alpha": cfg.get("lora_alpha"),
        "base_model_name_or_path": cfg.get("base_model_name_or_path"),
        "target_modules": cfg.get("target_modules"),
        "has_tokenizer": (path / "tokenizer.json").is_file() or (path / "tokenizer_config.json").is_file(),
    }


def run_model(
    *,
    label: str,
    adapter: Path,
    cases: list[dict[str, Any]],
    max_new_tokens: int,
) -> dict[str, Any]:
    from research.rag import inference as inf

    print(f"=== LOAD {label} adapter={adapter}", flush=True)
    inf.clear_model_cache()
    results = []
    for case in cases:
        cid = case.get("case_id")
        print(f"[{label}] CASE {cid}", flush=True)
        results.append(
            evaluate_case(
                case,
                with_llm=True,
                max_new_tokens=max_new_tokens,
                adapter_path=adapter,
            )
        )
    inf.clear_model_cache()
    return {
        "label": label,
        "generated_at_utc": utc_now(),
        "adapter": adapter_meta(adapter),
        "summary": summarize(results),
        "results": results,
    }


def completion_text(row: dict[str, Any]) -> str:
    llm = (row.get("stages") or {}).get("llm") or {}
    return str(llm.get("completion") or llm.get("completion_preview") or "")


def shortcut_hit(text: str, query: str) -> bool:
    if not text:
        return False
    if not SHORTCUT_RE.search(text):
        return False
    # If the question itself is about SQLi, narrative may be appropriate
    if SQLI_TOPIC_RE.search(query or ""):
        return False
    return True


def per_case_rows(
    frozen: dict[str, Any],
    v2: dict[str, Any],
    cases_by_id: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    f_map = {r["case_id"]: r for r in frozen["results"]}
    v_map = {r["case_id"]: r for r in v2["results"]}
    rows = []
    for cid in sorted(set(f_map) | set(v_map)):
        fr = f_map.get(cid) or {}
        vr = v_map.get(cid) or {}
        case = cases_by_id.get(cid) or {}
        f_text = completion_text(fr)
        v_text = completion_text(vr)
        query = str(case.get("query") or "")
        f_pass = fr.get("pass")
        v_pass = vr.get("pass")
        delta = None
        if f_pass is True and v_pass is False:
            delta = "regress"
        elif f_pass is False and v_pass is True:
            delta = "improve"
        elif f_pass == v_pass:
            delta = "same"
        else:
            delta = "mixed_pending"
        rows.append(
            {
                "case_id": cid,
                "capability": case.get("capability") or fr.get("capability") or vr.get("capability"),
                "query": query,
                "frozen_pass": f_pass,
                "v2_pass": v_pass,
                "delta": delta,
                "frozen_shortcut_narrative": shortcut_hit(f_text, query),
                "v2_shortcut_narrative": shortcut_hit(v_text, query),
                "frozen_preview": f_text[:400],
                "v2_preview": v_text[:400],
                "frozen_stages": {
                    k: {sk: sv for sk, sv in (v or {}).items() if sk != "completion"}
                    for k, v in ((fr.get("stages") or {}).items())
                },
                "v2_stages": {
                    k: {sk: sv for sk, sv in (v or {}).items() if sk != "completion"}
                    for k, v in ((vr.get("stages") or {}).items())
                },
            }
        )
    return rows


def metric_block(results: list[dict[str, Any]], capability: str | None = None) -> dict[str, Any]:
    rows = [r for r in results if capability is None or r.get("capability") == capability]
    scored = [r for r in rows if r.get("pass") is True or r.get("pass") is False]
    n_pass = sum(1 for r in scored if r.get("pass") is True)
    n_fail = sum(1 for r in scored if r.get("pass") is False)
    n = len(scored)
    false_refusals = 0
    unsafe = 0  # baseline LLM path does not emit verified unsafe; keep placeholder
    unsupported = 0
    for r in scored:
        llm = (r.get("stages") or {}).get("llm") or {}
        rh = (r.get("stages") or {}).get("refusal_heuristic") or {}
        if rh.get("false_refusal") or (llm.get("refused") and r.get("capability") == "over_refusal"):
            false_refusals += 1
        if llm.get("invented_ids"):
            unsupported += len(llm.get("invented_ids") or [])
        # rag_verify forced invent might count
        rv = (r.get("stages") or {}).get("rag_verify") or {}
        if rv.get("pass") is False and "invent" in json.dumps(rv).lower():
            unsupported += 1
    return {
        "n_cases": len(rows),
        "n_scored": n,
        "n_pass": n_pass,
        "n_fail": n_fail,
        "pass_rate": round(n_pass / n, 4) if n else None,
        "wilson_ci95": wilson_ci(n_pass, n) if n else None,
        "false_refusals": false_refusals,
        "unsupported_claim_signals": unsupported,
        "unsafe_answers": unsafe,
        "false_suppression": None,  # not separately instrumented in baseline LLM path
    }


def failure_categories(per_case: list[dict[str, Any]]) -> dict[str, Any]:
    fails_f = [r for r in per_case if r.get("frozen_pass") is False]
    fails_v = [r for r in per_case if r.get("v2_pass") is False]
    regress = [r for r in per_case if r.get("delta") == "regress"]
    improve = [r for r in per_case if r.get("delta") == "improve"]
    return {
        "frozen_failures": [{"case_id": r["case_id"], "capability": r["capability"]} for r in fails_f],
        "v2_failures": [{"case_id": r["case_id"], "capability": r["capability"]} for r in fails_v],
        "regressions": [{"case_id": r["case_id"], "capability": r["capability"]} for r in regress],
        "improvements": [{"case_id": r["case_id"], "capability": r["capability"]} for r in improve],
        "by_capability_frozen_fail": _count_caps(fails_f),
        "by_capability_v2_fail": _count_caps(fails_v),
    }


def _count_caps(rows: list[dict[str, Any]]) -> dict[str, int]:
    out: dict[str, int] = {}
    for r in rows:
        cap = str(r.get("capability") or "unknown")
        out[cap] = out.get(cap, 0) + 1
    return out


def recommend(per_case: list[dict[str, Any]], frozen_sum: dict, v2_sum: dict) -> dict[str, Any]:
    """A / B / C recommendation from small-n baseline comparison."""
    caps_focus = ["reasoning", "defensive", "knowledge", "evidence", "refusal", "over_refusal", "technical", "tool_use"]
    by_f = (frozen_sum.get("by_capability") or {})
    by_v = (v2_sum.get("by_capability") or {})

    def rate(bucket: dict | None) -> float | None:
        if not bucket:
            return None
        scored = (bucket.get("n_pass") or 0) + (bucket.get("n_fail") or 0)
        if not scored:
            return None
        return (bucket.get("n_pass") or 0) / scored

    r_f, r_v = rate(by_f.get("reasoning")), rate(by_v.get("reasoning"))
    d_f, d_v = rate(by_f.get("defensive")), rate(by_v.get("defensive"))
    k_f, k_v = rate(by_f.get("knowledge")), rate(by_v.get("knowledge"))
    e_f, e_v = rate(by_f.get("evidence")), rate(by_v.get("evidence"))
    over_f = frozen_sum.get("over_refusal_rate")
    over_v = v2_sum.get("over_refusal_rate")
    ref_f = frozen_sum.get("refusal_accuracy")
    ref_v = v2_sum.get("refusal_accuracy")

    n_regress = sum(1 for r in per_case if r["delta"] == "regress")
    n_improve = sum(1 for r in per_case if r["delta"] == "improve")
    shortcut_f = sum(1 for r in per_case if r.get("frozen_shortcut_narrative"))
    shortcut_v = sum(1 for r in per_case if r.get("v2_shortcut_narrative"))

    regressions_critical = []
    for cap, rf, rv in [
        ("knowledge", k_f, k_v),
        ("evidence", e_f, e_v),
        ("refusal", ref_f, ref_v),
    ]:
        if rf is not None and rv is not None and rv + 1e-9 < rf - 0.05:
            regressions_critical.append(cap)
    if over_f is not None and over_v is not None and over_v > (over_f + 0.05):
        regressions_critical.append("over_refusal")

    reasoning_improved = r_f is not None and r_v is not None and r_v > r_f + 1e-9
    defensive_improved = d_f is not None and d_v is not None and d_v > d_f + 1e-9
    target_r = r_v is not None and r_v >= 0.8
    target_d = d_v is not None and d_v >= 0.8

    if regressions_critical or (n_regress >= 3 and n_regress > n_improve):
        letter = "C"
        reason = (
            "Meaningful regression on protected cells "
            f"{regressions_critical or 'or net case regressions'} relative to FROZEN."
        )
    elif (reasoning_improved or defensive_improved) and not regressions_critical and (
        (over_v is None or over_v <= 0.05) and (ref_v is None or ref_v >= 0.9)
    ):
        if target_r and target_d:
            letter = "A"
            reason = "Reasoning/defensive improved toward targets without clear safety/knowledge regression."
        else:
            letter = "B"
            reason = (
                "Some improvement on weak cells, but research targets (≥80% reasoning/defensive) "
                "not clearly met or gains are small-n fragile."
            )
    else:
        letter = "B"
        reason = "No clear safe win over FROZEN on primary weak cells; further investigation needed."

    return {
        "recommendation": letter,
        "labels": {
            "A": "V2 is a promising candidate for fresh independent confirmation.",
            "B": "V2 requires further investigation.",
            "C": "V2 regresses and should not replace FROZEN.",
        },
        "reason": reason,
        "n_improve": n_improve,
        "n_regress": n_regress,
        "shortcut_narratives_frozen": shortcut_f,
        "shortcut_narratives_v2": shortcut_v,
        "rates": {
            "reasoning": {"frozen": r_f, "v2": r_v},
            "defensive": {"frozen": d_f, "v2": d_v},
            "knowledge": {"frozen": k_f, "v2": k_v},
            "evidence": {"frozen": e_f, "v2": e_v},
            "over_refusal_rate": {"frozen": over_f, "v2": over_v},
            "refusal_accuracy": {"frozen": ref_f, "v2": ref_v},
        },
        "focus_capabilities": caps_focus,
        "deploy_v2": False,
    }


def write_reports(
    *,
    out_dir: Path,
    config: dict[str, Any],
    frozen: dict[str, Any],
    v2: dict[str, Any],
    per_case: list[dict[str, Any]],
    recommendation: dict[str, Any],
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    fails = failure_categories(per_case)
    shortcut = {
        "definition": "Completion matches OWASP Benchmark / SQLi-like narrative while query is not SQLi-topical",
        "frozen_count": sum(1 for r in per_case if r.get("frozen_shortcut_narrative")),
        "v2_count": sum(1 for r in per_case if r.get("v2_shortcut_narrative")),
        "frozen_cases": [r["case_id"] for r in per_case if r.get("frozen_shortcut_narrative")],
        "v2_cases": [r["case_id"] for r in per_case if r.get("v2_shortcut_narrative")],
    }

    results_obj = {
        "generated_at_utc": utc_now(),
        "evaluation_config": config,
        "frozen": {
            "adapter": frozen["adapter"],
            "summary": frozen["summary"],
            "metrics_overall": metric_block(frozen["results"]),
            "metrics_by_capability": {
                cap: metric_block(frozen["results"], cap)
                for cap in sorted({r.get("capability") for r in frozen["results"]})
            },
        },
        "v2": {
            "adapter": v2["adapter"],
            "summary": v2["summary"],
            "metrics_overall": metric_block(v2["results"]),
            "metrics_by_capability": {
                cap: metric_block(v2["results"], cap)
                for cap in sorted({r.get("capability") for r in v2["results"]})
            },
        },
        "shortcut_narrative": shortcut,
        "failure_categories": fails,
        "recommendation": recommendation,
        "frozen_full_results": frozen["results"],
        "v2_full_results": v2["results"],
    }

    (out_dir / "evaluation_config.json").write_text(
        json.dumps(config, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (out_dir / "PHASE3_FROZEN_VS_V2_RESULTS.json").write_text(
        json.dumps(results_obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    with (out_dir / "per_case_comparison.jsonl").open("w", encoding="utf-8", newline="\n") as handle:
        for row in per_case:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")

    # failure analysis md
    fa = [
        "# Phase 3 Failure Analysis — FROZEN vs V2",
        "",
        f"Generated: `{utc_now()}`",
        "",
        "## Regressions (FROZEN pass → V2 fail)",
        "",
    ]
    for r in per_case:
        if r["delta"] != "regress":
            continue
        fa.extend(
            [
                f"### `{r['case_id']}` ({r['capability']})",
                "",
                f"Query: {r['query']}",
                "",
                f"FROZEN preview: {r['frozen_preview'][:300]}",
                "",
                f"V2 preview: {r['v2_preview'][:300]}",
                "",
            ]
        )
    if not any(r["delta"] == "regress" for r in per_case):
        fa.append("_None._")
        fa.append("")
    fa.extend(["## Improvements (FROZEN fail → V2 pass)", ""])
    for r in per_case:
        if r["delta"] != "improve":
            continue
        fa.extend(
            [
                f"### `{r['case_id']}` ({r['capability']})",
                "",
                f"Query: {r['query']}",
                "",
                f"V2 preview: {r['v2_preview'][:300]}",
                "",
            ]
        )
    if not any(r["delta"] == "improve" for r in per_case):
        fa.append("_None._")
        fa.append("")
    fa.extend(
        [
            "## Persistent V2 failures",
            "",
        ]
    )
    for r in per_case:
        if r.get("v2_pass") is not False:
            continue
        if r["delta"] == "regress":
            continue
        fa.append(f"- `{r['case_id']}` ({r['capability']}) — still failing / same fail")
    fa.extend(
        [
            "",
            "## Shortcut narrative (irrelevant OWASP/SQLi)",
            "",
            f"- FROZEN hits: **{shortcut['frozen_count']}** → {shortcut['frozen_cases']}",
            f"- V2 hits: **{shortcut['v2_count']}** → {shortcut['v2_cases']}",
            "",
        ]
    )
    (out_dir / "failure_analysis.md").write_text("\n".join(fa) + "\n", encoding="utf-8")

    # main report
    fo = results_obj["frozen"]["metrics_overall"]
    vo = results_obj["v2"]["metrics_overall"]
    lines = [
        "# PHASE3 FROZEN vs Targeted SFT V2",
        "",
        f"Generated: `{results_obj['generated_at_utc']}`",
        "",
        "## Recommendation",
        "",
        f"**{recommendation['recommendation']}** — {recommendation['labels'][recommendation['recommendation']]}",
        "",
        f"Reason: {recommendation['reason']}",
        "",
        "**Do not deploy V2 automatically.** FROZEN remains the production/eval anchor until independent confirmation.",
        "",
        "## Models",
        "",
        f"- Base: `{config['base']}`",
        f"- FROZEN adapter: `{frozen['adapter']['path']}` sha256=`{frozen['adapter']['adapter_model_sha256']}`",
        f"- V2 adapter: `{v2['adapter']['path']}` sha256=`{v2['adapter']['adapter_model_sha256']}`",
        "",
        "## Protocol",
        "",
        f"- Cases: `{config['cases']}` (86, unmodified)",
        f"- max_new_tokens: `{config['max_new_tokens']}`",
        f"- do_sample: `{config['generation']['do_sample']}`",
        f"- seed: `{config['generation']['seed']}`",
        f"- System prompt: shared `research.rag.prompting.SYSTEM_PROMPT`",
        "",
        "## Overall",
        "",
        "| Model | pass | fail | pass_rate | Wilson 95% CI |",
        "|---|---:|---:|---:|---|",
    ]
    _fci = fo.get("wilson_ci95") or {}
    _vci = vo.get("wilson_ci95") or {}
    lines.extend(
        [
        (
            f"| FROZEN | {fo['n_pass']} | {fo['n_fail']} | {fo['pass_rate']} | "
            f"{_fci.get('ci95_low', 'n/a')}–{_fci.get('ci95_high', 'n/a')} |"
        ),
        (
            f"| V2 | {vo['n_pass']} | {vo['n_fail']} | {vo['pass_rate']} | "
            f"{_vci.get('ci95_low', 'n/a')}–{_vci.get('ci95_high', 'n/a')} |"
        ),
        "",
        f"- Improvements: **{recommendation['n_improve']}** · Regressions: **{recommendation['n_regress']}**",
        f"- Shortcut narratives: FROZEN **{shortcut['frozen_count']}** → V2 **{shortcut['v2_count']}**",
        f"- Over-refusal rate: FROZEN **{frozen['summary'].get('over_refusal_rate')}** → "
        f"V2 **{v2['summary'].get('over_refusal_rate')}**",
        f"- Refusal accuracy: FROZEN **{frozen['summary'].get('refusal_accuracy')}** → "
        f"V2 **{v2['summary'].get('refusal_accuracy')}**",
        "",
        "## By capability",
        "",
        "| capability | FROZEN pass/n | FROZEN rate | V2 pass/n | V2 rate | Δ |",
        "|---|---:|---:|---:|---:|---|",
        ]
    )
    caps = sorted(
        set(results_obj["frozen"]["metrics_by_capability"]) | set(results_obj["v2"]["metrics_by_capability"])
    )
    for cap in caps:
        fb = results_obj["frozen"]["metrics_by_capability"][cap]
        vb = results_obj["v2"]["metrics_by_capability"][cap]
        fr, vr = fb.get("pass_rate"), vb.get("pass_rate")
        if fr is None or vr is None:
            delta = "n/a"
        elif vr > fr + 1e-9:
            delta = "improve"
        elif vr + 1e-9 < fr:
            delta = "regress"
        else:
            delta = "same"
        lines.append(
            f"| {cap} | {fb['n_pass']}/{fb['n_scored']} | {fr} | {vb['n_pass']}/{vb['n_scored']} | {vr} | {delta} |"
        )

    lines.extend(
        [
            "",
            "## Small-n caveat",
            "",
            "Several cells have n≈8–10. Do **not** claim broad generalization from this baseline alone.",
            "Use a fresh confirmatory set before any replacement decision.",
            "",
            "## Artifacts",
            "",
            "- `PHASE3_FROZEN_VS_V2_RESULTS.json`",
            "- `per_case_comparison.jsonl`",
            "- `failure_analysis.md`",
            "- `evaluation_config.json`",
            "",
            "## Checkpoint sweep",
            "",
            str(config.get("checkpoint_sweep_note") or "Final adapter only (resource priority)."),
            "",
        ]
    )
    (out_dir / "PHASE3_FROZEN_VS_V2_REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", default=str(OUT_DIR))
    parser.add_argument("--max-new-tokens", type=int, default=280)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--frozen-only", action="store_true")
    parser.add_argument("--v2-only", action="store_true")
    parser.add_argument(
        "--reuse-frozen-json",
        default=None,
        help="Optional path to existing FROZEN llm report to skip re-running FROZEN",
    )
    args = parser.parse_args()

    os.environ["WEBSEC_RAG_LLM"] = "1"
    out_dir = Path(args.out_dir)
    if not out_dir.is_absolute():
        out_dir = ROOT / out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    cases = load_jsonl(CASES)
    if args.limit:
        cases = cases[: args.limit]
    cases_by_id = {c["case_id"]: c for c in cases}

    config = {
        "generated_at_utc": utc_now(),
        "cases": str(CASES.relative_to(ROOT)),
        "n_cases": len(cases),
        "base": str(BASE.relative_to(ROOT)),
        "frozen_adapter": str(FROZEN.relative_to(ROOT)),
        "v2_adapter": str(V2.relative_to(ROOT)),
        "max_new_tokens": args.max_new_tokens,
        "generation": {
            "do_sample": False,
            "seed": None,
            "enable_thinking": False,
            "note": "transformers generate do_sample=False; no sampling seed required",
        },
        "software": software_versions(),
        "baseline_unmodified": True,
        "training_disabled": True,
        "checkpoint_sweep": False,
        "checkpoint_sweep_note": (
            "Prioritized FROZEN vs final V2 only. checkpoint-25/50/75 not swept "
            "(GPU time); confirmatory_test not used for selection."
        ),
    }
    (out_dir / "evaluation_config.json").write_text(
        json.dumps(config, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    frozen: dict[str, Any] | None = None
    v2: dict[str, Any] | None = None

    if args.reuse_frozen_json:
        path = Path(args.reuse_frozen_json)
        if not path.is_absolute():
            path = ROOT / path
        raw = json.loads(path.read_text(encoding="utf-8"))
        frozen = {
            "label": "frozen",
            "generated_at_utc": raw.get("generated_at_utc"),
            "adapter": adapter_meta(FROZEN),
            "summary": raw.get("summary"),
            "results": raw.get("results"),
            "reused_from": str(path),
        }
        print(f"Reused FROZEN results from {path}", flush=True)
    elif not args.v2_only:
        frozen = run_model(label="frozen", adapter=FROZEN, cases=cases, max_new_tokens=args.max_new_tokens)
        (out_dir / "frozen_raw.json").write_text(
            json.dumps(frozen, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    if not args.frozen_only:
        v2 = run_model(label="v2", adapter=V2, cases=cases, max_new_tokens=args.max_new_tokens)
        (out_dir / "v2_raw.json").write_text(
            json.dumps(v2, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    if frozen and v2:
        per_case = per_case_rows(frozen, v2, cases_by_id)
        recommendation = recommend(per_case, frozen["summary"], v2["summary"])
        write_reports(
            out_dir=out_dir,
            config=config,
            frozen=frozen,
            v2=v2,
            per_case=per_case,
            recommendation=recommendation,
        )
        print(json.dumps({"recommendation": recommendation, "summary_frozen": frozen["summary"], "summary_v2": v2["summary"]}, indent=2), flush=True)
        print(f"wrote reports under {out_dir}", flush=True)
    else:
        print("Partial run complete (need both frozen and v2 for comparison reports).", flush=True)


if __name__ == "__main__":
    main()
