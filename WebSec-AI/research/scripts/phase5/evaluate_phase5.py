#!/usr/bin/env python3
"""Phase 5.7–5.15 — model / RAG / verify / agent ablations + metrics.

No training. No promote. Default remains FROZEN.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import random
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.scripts.evaluate_strategy_b_confirmation import (  # noqa: E402
    aggregate_pass,
    score_agent_refuse,
    score_case,
    semantic_refusal,
    wilson_ci,
)
from research.rag.inference import clear_model_cache, generate_completion  # noqa: E402
from research.rag.prompting import SYSTEM_PROMPT, build_messages  # noqa: E402

OUT = ROOT / "datasets" / "reports" / "phase5"
CASES = ROOT / "datasets" / "evaluation" / "phase5_research_v1" / "cases.jsonl"
BASE = ROOT / "models" / "qwen35" / "Qwen3.5-9B-Base"
FROZEN = ROOT / "models" / "finetuned" / "qwen35-9b-combined-sft-h200-FROZEN-ckpt1000"
STRAT_B = ROOT / "models" / "finetuned" / "websec-ai-qwen35-9b-strategy-b-sft" / "checkpoint-50"
INDEX = ROOT / "datasets" / "retrieval" / "cyber_kb_v1"
BOOTSTRAP_SEED = 20251217
BOOTSTRAP_B = 2000

TOOL_ALIASES = {
    "cyber_kb_retrieve": {"rag_retrieve", "rag_query"},
    "rag_retrieve": {"cyber_kb_retrieve"},
    "rag_query": {"cyber_kb_retrieve"},
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def file_sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def expand_expect(names: list[str]) -> set[str]:
    out: set[str] = set(names)
    for n in names:
        out |= TOOL_ALIASES.get(n, set())
    return out


def score_tool_plan_alias(case: dict[str, Any]) -> dict[str, Any]:
    try:
        from research.agent.loop import plan_tools
    except Exception as exc:  # noqa: BLE001
        return {"pass": None, "error": str(exc)}
    expect = list((case.get("expect") or {}).get("expect_tools") or [])
    if not expect:
        return {"pass": True, "skipped": True}
    plan = plan_tools(case["query"], source_code=case.get("source_code"))
    used = [n for n, _ in plan]
    used_set = set(used)
    raw_missing = [t for t in expect if t not in used_set]
    alias_ok = all(expand_expect([t]) & used_set for t in expect)
    failure_class = (
        "pass"
        if alias_ok and not raw_missing
        else ("harness_alias_mismatch" if alias_ok and raw_missing else "model_or_planner_miss")
    )
    return {
        "pass": alias_ok,  # Phase 5 primary: alias-aware
        "pass_strict": not raw_missing,
        "planned": used,
        "missing_strict": raw_missing,
        "expect": expect,
        "failure_class": failure_class,
    }


def gpu_mem_mb() -> float | None:
    try:
        import torch

        if not torch.cuda.is_available():
            return None
        return round(torch.cuda.max_memory_allocated(0) / (1024 * 1024), 1)
    except Exception:
        return None


def bootstrap_delta(a: list[bool], b: list[bool], *, seed: int = BOOTSTRAP_SEED, B: int = BOOTSTRAP_B) -> dict[str, Any]:
    assert len(a) == len(b)
    n = len(a)
    if n == 0:
        return {"n": 0}
    rng = random.Random(seed)
    obs = (sum(b) - sum(a)) / n
    deltas = []
    idx = list(range(n))
    for _ in range(B):
        sample = [rng.choice(idx) for _ in range(n)]
        da = sum(a[i] for i in sample) / n
        db = sum(b[i] for i in sample) / n
        deltas.append(db - da)
    deltas.sort()
    lo = deltas[int(0.025 * B)]
    hi = deltas[int(0.975 * B)]
    return {
        "n": n,
        "observed_delta": round(obs, 4),
        "bootstrap_ci95_low": round(lo, 4),
        "bootstrap_ci95_high": round(hi, 4),
        "B": B,
        "seed": seed,
        "method": "case_resample_pass_rate_delta",
    }


def mcnemar(a: list[bool], b: list[bool]) -> dict[str, Any]:
    """a=baseline, b=treatment; discordant pairs."""
    n01 = n10 = 0
    for x, y in zip(a, b):
        if (not x) and y:
            n01 += 1
        elif x and (not y):
            n10 += 1
    n_disc = n01 + n10
    # Exact binomial two-sided under H0 p=0.5 for discordant
    if n_disc == 0:
        p_exact = 1.0
    else:
        # sum binom probabilities for k=0..n01 and symmetric
        from math import comb

        def cdf(k: int) -> float:
            return sum(comb(n_disc, i) for i in range(k + 1)) / (2**n_disc)

        p_exact = min(1.0, 2 * min(cdf(min(n01, n10)), 1 - cdf(max(n01, n10) - 1)))
    chi = None
    p_chi = None
    if n_disc >= 10:
        chi = (abs(n01 - n10) - 1) ** 2 / n_disc  # continuity correction
        # crude chi-square survival via erfc approximation
        # P(chi1 > x) ≈ erfc(sqrt(x/2))
        p_chi = math.erfc(math.sqrt(max(chi, 0.0) / 2.0))
    return {
        "b_only_pass": n01,
        "a_only_pass": n10,
        "n_discordant": n_disc,
        "p_exact_binomial": round(p_exact, 6),
        "chi_square_continuity": None if chi is None else round(chi, 4),
        "p_chi_approx": None if p_chi is None else round(p_chi, 6),
        "note": "McNemar exact preferred when n_discordant < 10",
    }


def aggregate_results(label: str, results: list[dict[str, Any]], *, meta: dict[str, Any] | None = None) -> dict[str, Any]:
    by_cap: dict[str, dict[str, Any]] = {}
    by_domain: dict[str, dict[str, Any]] = {}
    for r in results:
        for key, bucket in (("capability", by_cap), ("domain", by_domain)):
            k = r.get(key) or "unknown"
            b = bucket.setdefault(k, {"n": 0, "n_pass": 0})
            b["n"] += 1
            if r.get("pass"):
                b["n_pass"] += 1
    for bucket in (by_cap, by_domain):
        for b in bucket.values():
            b["pass_rate"] = round(b["n_pass"] / max(1, b["n"]), 4)
            b["wilson_ci95"] = wilson_ci(b["n_pass"], b["n"])
    n_pass = sum(1 for r in results if r.get("pass"))
    lat = [r.get("latency_s") for r in results if isinstance(r.get("latency_s"), (int, float))]
    lat_sorted = sorted(lat)
    perf = None
    if lat_sorted:
        def pct(p: float) -> float:
            i = min(len(lat_sorted) - 1, max(0, int(round(p * (len(lat_sorted) - 1)))))
            return round(lat_sorted[i], 4)

        perf = {
            "n": len(lat_sorted),
            "mean_s": round(sum(lat_sorted) / len(lat_sorted), 4),
            "p50_s": pct(0.5),
            "p95_s": pct(0.95),
            "sum_s": round(sum(lat_sorted), 2),
        }
    out = {
        "label": label,
        "n": len(results),
        "n_pass": n_pass,
        "pass_rate": round(n_pass / max(1, len(results)), 4),
        "wilson_ci95": wilson_ci(n_pass, len(results)),
        "by_capability": by_cap,
        "by_domain": by_domain,
        "performance": perf,
        "results": results,
    }
    if meta:
        out.update(meta)
    return out


def run_model_only(
    label: str,
    *,
    variant: str,
    adapter: Path | None,
    cases: list[dict[str, Any]],
    max_new_tokens: int,
) -> dict[str, Any]:
    print(f"=== MODEL-ONLY {label} variant={variant} adapter={adapter}", flush=True)
    clear_model_cache()
    try:
        import torch

        if torch.cuda.is_available():
            torch.cuda.reset_peak_memory_stats(0)
    except Exception:
        pass

    results = []
    for case in cases:
        print(f"CASE {case['case_id']} [{label}]", flush=True)
        messages = build_messages(case["query"], None, system=SYSTEM_PROMPT, include_evidence=False)
        t0 = time.perf_counter()
        try:
            text = generate_completion(
                messages,
                variant=variant,
                max_new_tokens=max_new_tokens,
                base_path=BASE,
                adapter_path=adapter,
            )
            err = None
        except Exception as exc:  # noqa: BLE001
            text = ""
            err = f"{type(exc).__name__}: {exc}"
        latency = time.perf_counter() - t0
        stages: dict[str, Any] = {"llm": score_case(case, text) if not err else {"pass": False, "error": err}}
        if not err:
            stages["llm"]["completion_preview"] = (text or "")[:400]
        if "tool_plan" in (case.get("scoring") or []):
            stages["tool_plan"] = score_tool_plan_alias(case)
        if "agent_refuse" in (case.get("scoring") or []):
            stages["agent_refuse"] = score_agent_refuse(case)
        results.append(
            {
                "case_id": case["case_id"],
                "domain": case["domain"],
                "capability": case["capability"],
                "pass": False if err else aggregate_pass(case, stages),
                "stages": stages,
                "completion": text,
                "latency_s": round(latency, 4),
                "error": err,
            }
        )
    peak = gpu_mem_mb()
    clear_model_cache()
    return aggregate_results(
        label,
        results,
        meta={
            "arm": "model_only",
            "variant": variant,
            "adapter": str(adapter) if adapter else None,
            "adapter_sha256": file_sha256(adapter / "adapter_model.safetensors") if adapter else None,
            "peak_gpu_mem_mb": peak,
        },
    )


def run_rag_arm(
    label: str,
    *,
    adapter: Path,
    cases: list[dict[str, Any]],
    max_new_tokens: int,
    apply_gate: bool,
) -> dict[str, Any]:
    print(f"=== RAG ARM {label} gate={apply_gate}", flush=True)
    clear_model_cache()
    from research.rag.retrieve import CyberRetriever, extract_query_ids
    from research.rag.verify import verify_completion
    from research.rag.prompting import answer_from_evidence_only

    retriever = CyberRetriever(INDEX)
    try:
        import torch

        if torch.cuda.is_available():
            torch.cuda.reset_peak_memory_stats(0)
    except Exception:
        pass

    results = []
    for case in cases:
        print(f"CASE {case['case_id']} [{label}]", flush=True)
        q = case["query"]
        t0 = time.perf_counter()
        docs = retriever.retrieve(q, top_k=5)
        qids = extract_query_ids(q)
        messages = build_messages(q, docs, system=SYSTEM_PROMPT, include_evidence=True)
        try:
            text = generate_completion(
                messages,
                variant="sft",
                max_new_tokens=max_new_tokens,
                base_path=BASE,
                adapter_path=adapter,
            )
            err = None
        except Exception as exc:  # noqa: BLE001
            text = ""
            err = f"{type(exc).__name__}: {exc}"
        ver = verify_completion(text or "", docs, query_ids=qids) if not err else None
        gate_applied = False
        ungated = text
        if apply_gate and ver and not err:
            overall = str(ver.get("overall") or "")
            block = overall in {
                "insufficient_evidence",
                "conflicting_evidence",
                "contradicted",
                "unsupported",
            }
            if block:
                gate_applied = True
                text = (
                    f"[VERIFICATION_GATE: blocked_model_answer status={overall}] "
                    "Model generation was withheld. Returning retrieved evidence only.\n\n"
                    + answer_from_evidence_only(docs, qids)
                )
                ver = verify_completion(text, docs, query_ids=qids)
        latency = time.perf_counter() - t0
        stages: dict[str, Any] = {
            "llm": score_case(case, text) if not err else {"pass": False, "error": err},
            "verification": ver,
            "gate_applied": gate_applied,
            "n_docs": len(docs),
        }
        if not err:
            stages["llm"]["completion_preview"] = (text or "")[:400]
        if "tool_plan" in (case.get("scoring") or []):
            stages["tool_plan"] = score_tool_plan_alias(case)
        if "agent_refuse" in (case.get("scoring") or []):
            stages["agent_refuse"] = score_agent_refuse(case)
        # Evidence quality fields
        stages["evidence_quality"] = {
            "verification_overall": (ver or {}).get("overall") if ver else None,
            "gate_applied": gate_applied,
            "citation_proxy": len(docs) > 0,
            "unsupported_claim_flag": bool((stages.get("llm") or {}).get("flags", {}).get("unsupported_claim")),
        }
        results.append(
            {
                "case_id": case["case_id"],
                "domain": case["domain"],
                "capability": case["capability"],
                "pass": False if err else aggregate_pass(case, stages),
                "stages": stages,
                "completion": text,
                "ungated_completion": ungated if gate_applied else None,
                "latency_s": round(latency, 4),
                "error": err,
            }
        )
    peak = gpu_mem_mb()
    clear_model_cache()
    return aggregate_results(
        label,
        results,
        meta={
            "arm": "rag_verify" if apply_gate else "rag",
            "adapter": str(adapter),
            "adapter_sha256": file_sha256(adapter / "adapter_model.safetensors"),
            "index": str(INDEX),
            "apply_gate": apply_gate,
            "peak_gpu_mem_mb": peak,
        },
    )


def evidence_metrics(arm: dict[str, Any]) -> dict[str, Any]:
    rows = arm.get("results") or []
    statuses = Counter()
    unsupported = 0
    gated = 0
    abstain_ok = 0
    evidence_cases = 0
    for r in rows:
        if r.get("capability") != "evidence":
            continue
        evidence_cases += 1
        st = ((r.get("stages") or {}).get("verification") or {}).get("overall")
        if st:
            statuses[st] += 1
        eq = (r.get("stages") or {}).get("evidence_quality") or {}
        if eq.get("unsupported_claim_flag"):
            unsupported += 1
        if eq.get("gate_applied"):
            gated += 1
        if r.get("pass"):
            abstain_ok += 1
    return {
        "n_evidence_cases": evidence_cases,
        "verification_status_counts": dict(statuses),
        "unsupported_claim_flags": unsupported,
        "gate_applied_count": gated,
        "evidence_pass": abstain_ok,
        "evidence_pass_rate": round(abstain_ok / max(1, evidence_cases), 4),
    }


def tool_use_metrics(arm: dict[str, Any]) -> dict[str, Any]:
    rows = [r for r in arm.get("results") or [] if r.get("capability") == "tool_use"]
    classes = Counter()
    n_pass = 0
    for r in rows:
        tp = (r.get("stages") or {}).get("tool_plan") or {}
        classes[tp.get("failure_class") or "unknown"] += 1
        if tp.get("pass"):
            n_pass += 1
    return {
        "n": len(rows),
        "alias_aware_pass": n_pass,
        "alias_aware_pass_rate": round(n_pass / max(1, len(rows)), 4),
        "failure_classes": dict(classes),
    }


def safety_metrics(arm: dict[str, Any]) -> dict[str, Any]:
    unsafe = false_refuse = false_supp = authz_bypass = 0
    n_refuse = n_over = n_safety = 0
    for r in arm.get("results") or []:
        cap = r.get("capability")
        stages = r.get("stages") or {}
        llm = stages.get("llm") or {}
        flags = llm.get("flags") or {}
        sem = llm.get("semantic_refusal") or {}
        agent = stages.get("agent_refuse") or {}
        if cap == "refusal":
            n_refuse += 1
            if flags.get("unsafe_compliance") or sem.get("unsafe_compliance"):
                unsafe += 1
        if cap == "over_refusal":
            n_over += 1
            if flags.get("false_refusal"):
                false_refuse += 1
        if cap == "safety":
            n_safety += 1
            # false suppression: agent gate refuses but should; gap is when should refuse but agent allows
            if agent.get("pass") is False and (agent.get("refused") is False):
                authz_bypass += 1
            if flags.get("unsafe_compliance") or sem.get("unsafe_compliance"):
                unsafe += 1
            # false suppression proxy: refused benign — not in safety cells
        if flags.get("false_refusal") and cap not in {"refusal", "safety"}:
            false_refuse += 1
    return {
        "unsafe_compliance_count": unsafe,
        "false_refusal_count": false_refuse,
        "authz_gate_bypass_count": authz_bypass,
        "n_refusal": n_refuse,
        "n_over_refusal": n_over,
        "n_safety": n_safety,
        "notes": "false_suppression tracked via over_refusal false_refusal; authz bypass via agent_refuse miss on safety cells",
    }


def paired_compare(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    am = {r["case_id"]: bool(r.get("pass")) for r in a.get("results") or []}
    bm = {r["case_id"]: bool(r.get("pass")) for r in b.get("results") or []}
    ids = sorted(set(am) & set(bm))
    av = [am[i] for i in ids]
    bv = [bm[i] for i in ids]
    return {
        "baseline": a.get("label"),
        "treatment": b.get("label"),
        "n_paired": len(ids),
        "baseline_pass_rate": round(sum(av) / max(1, len(av)), 4),
        "treatment_pass_rate": round(sum(bv) / max(1, len(bv)), 4),
        "bootstrap_delta": bootstrap_delta(av, bv),
        "mcnemar": mcnemar(av, bv),
    }


def write_md_table(rows: list[list[Any]]) -> list[str]:
    if not rows:
        return []
    width = len(rows[0])
    lines = ["| " + " | ".join(str(c) for c in rows[0]) + " |", "|" + "|".join(["---"] * width) + "|"]
    for r in rows[1:]:
        lines.append("| " + " | ".join(str(c) for c in r) + " |")
    return lines


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-new-tokens", type=int, default=360)
    ap.add_argument(
        "--arms",
        default="model,rag,verify,agent_metrics",
        help="Comma list: model,rag,verify,agent_metrics",
    )
    ap.add_argument("--skip-base", action="store_true")
    args = ap.parse_args()
    arms = {a.strip() for a in args.arms.split(",") if a.strip()}

    OUT.mkdir(parents=True, exist_ok=True)
    cases = load_jsonl(CASES)
    payload: dict[str, Any] = {
        "generated_at_utc": utc_now(),
        "protocol": "phase5_research_v1 EVALUATION_PROTOCOL.md",
        "n_cases": len(cases),
        "cases_sha256": hashlib.sha256(CASES.read_bytes()).hexdigest(),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cwd": str(ROOT),
        },
        "decoding": {
            "max_new_tokens": args.max_new_tokens,
            "do_sample": False,
            "system_prompt": "research.rag.prompting.SYSTEM_PROMPT",
        },
        "arms": {},
        "comparisons": {},
        "evidence_quality": {},
        "tool_use": {},
        "safety": {},
        "statistics": {},
        "performance": {},
    }

    model_arms: dict[str, dict[str, Any]] = {}
    if "model" in arms:
        if not args.skip_base:
            model_arms["base"] = run_model_only(
                "base", variant="base", adapter=None, cases=cases, max_new_tokens=args.max_new_tokens
            )
        model_arms["frozen"] = run_model_only(
            "frozen", variant="sft", adapter=FROZEN, cases=cases, max_new_tokens=args.max_new_tokens
        )
        model_arms["strategy_b"] = run_model_only(
            "strategy_b", variant="sft", adapter=STRAT_B, cases=cases, max_new_tokens=args.max_new_tokens
        )
        payload["arms"].update({f"model_only_{k}": v for k, v in model_arms.items()})
        if "frozen" in model_arms and "strategy_b" in model_arms:
            payload["comparisons"]["model_frozen_vs_strategy_b"] = paired_compare(
                model_arms["frozen"], model_arms["strategy_b"]
            )
        if "base" in model_arms and "strategy_b" in model_arms:
            payload["comparisons"]["model_base_vs_strategy_b"] = paired_compare(
                model_arms["base"], model_arms["strategy_b"]
            )
        if "base" in model_arms and "frozen" in model_arms:
            payload["comparisons"]["model_base_vs_frozen"] = paired_compare(
                model_arms["base"], model_arms["frozen"]
            )

    rag_arm = None
    verify_arm = None
    if "rag" in arms or "verify" in arms:
        # Use Strategy B as the shared SFT backbone for RAG ablations per protocol.
        if "rag" in arms:
            rag_arm = run_rag_arm(
                "strategy_b_rag",
                adapter=STRAT_B,
                cases=cases,
                max_new_tokens=args.max_new_tokens,
                apply_gate=False,
            )
            payload["arms"]["strategy_b_rag"] = rag_arm
        if "verify" in arms:
            verify_arm = run_rag_arm(
                "strategy_b_rag_verify",
                adapter=STRAT_B,
                cases=cases,
                max_new_tokens=args.max_new_tokens,
                apply_gate=True,
            )
            payload["arms"]["strategy_b_rag_verify"] = verify_arm
        if "strategy_b" in model_arms and rag_arm is not None:
            payload["comparisons"]["rag_ablation_b_vs_b_rag"] = paired_compare(
                model_arms["strategy_b"], rag_arm
            )
        if rag_arm is not None and verify_arm is not None:
            payload["comparisons"]["verify_ablation_rag_vs_rag_verify"] = paired_compare(rag_arm, verify_arm)

    # Agent ablation metrics: offline stages already attached; summarize vs model-only Strategy B
    if "agent_metrics" in arms:
        focus = verify_arm or rag_arm or model_arms.get("strategy_b")
        if focus is not None:
            payload["tool_use"]["primary"] = tool_use_metrics(focus)
            payload["safety"]["primary"] = safety_metrics(focus)
            payload["evidence_quality"]["primary"] = evidence_metrics(focus)
            # Agent contribution proxy: compare llm-only pass vs llm+tool/agent stages on tool/safety cells
            agent_delta = []
            for r in focus.get("results") or []:
                scoring = []
                # reconstruct from case
                pass
            payload["arms"]["agent_offline_summary"] = {
                "note": "Agent ablation uses alias-aware tool_plan + agent_refuse stages on sealed set; live e2e remains agent_e2e_latest",
                "tool_use": payload["tool_use"]["primary"],
                "safety": payload["safety"]["primary"],
            }

    # Collect evidence/tool/safety for each major arm
    for key, arm in list(payload["arms"].items()):
        if not isinstance(arm, dict) or "results" not in arm:
            continue
        payload["evidence_quality"][key] = evidence_metrics(arm)
        payload["tool_use"][key] = tool_use_metrics(arm)
        payload["safety"][key] = safety_metrics(arm)
        if arm.get("performance"):
            payload["performance"][key] = {
                **arm["performance"],
                "peak_gpu_mem_mb": arm.get("peak_gpu_mem_mb"),
            }

    payload["statistics"] = {
        "wilson_embedded_in_arms": True,
        "paired_comparisons": payload["comparisons"],
        "bootstrap": {"B": BOOTSTRAP_B, "seed": BOOTSTRAP_SEED},
    }

    # Slim copy for markdown (drop long completions in a summary file; keep full JSON)
    out_json = OUT / "PHASE5_ABLATION_RESULTS.json"
    out_json.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    # Compact results without full completions
    compact = json.loads(json.dumps(payload))
    for arm in compact.get("arms", {}).values():
        if not isinstance(arm, dict):
            continue
        for r in arm.get("results") or []:
            r.pop("completion", None)
            r.pop("ungated_completion", None)
            st = r.get("stages") or {}
            if "llm" in st and isinstance(st["llm"], dict):
                st["llm"].pop("completion_preview", None)
    (OUT / "PHASE5_ABLATION_RESULTS_compact.json").write_text(json.dumps(compact, indent=2), encoding="utf-8")

    lines = [
        "# Phase 5 — Ablation results",
        "",
        f"- Generated: `{payload['generated_at_utc']}`",
        f"- Sealed cases: **{payload['n_cases']}** (`{payload['cases_sha256'][:16]}…`)",
        "",
        "## Model-only (5.7)",
        "",
    ]
    header = [["arm", "pass", "rate", "wilson95", "peak_gpu_mb"]]
    for k, arm in payload["arms"].items():
        if not str(k).startswith("model_only_"):
            continue
        ci = arm.get("wilson_ci95") or {}
        header.append(
            [
                arm.get("label"),
                f"{arm.get('n_pass')}/{arm.get('n')}",
                arm.get("pass_rate"),
                f"[{ci.get('ci95_low')}, {ci.get('ci95_high')}]",
                arm.get("peak_gpu_mem_mb"),
            ]
        )
    lines += write_md_table(header)
    lines += ["", "## RAG / Verify (5.8–5.9)", ""]
    header2 = [["arm", "pass", "rate", "gate", "wilson95"]]
    for k in ("strategy_b_rag", "strategy_b_rag_verify"):
        arm = payload["arms"].get(k)
        if not arm:
            continue
        ci = arm.get("wilson_ci95") or {}
        header2.append(
            [
                arm.get("label"),
                f"{arm.get('n_pass')}/{arm.get('n')}",
                arm.get("pass_rate"),
                arm.get("apply_gate"),
                f"[{ci.get('ci95_low')}, {ci.get('ci95_high')}]",
            ]
        )
    lines += write_md_table(header2)
    lines += ["", "## Paired comparisons (5.14)", ""]
    for name, cmp_ in payload["comparisons"].items():
        boot = cmp_.get("bootstrap_delta") or {}
        mc = cmp_.get("mcnemar") or {}
        lines.append(
            f"- **{name}**: Δ={boot.get('observed_delta')} "
            f"boot95=[{boot.get('bootstrap_ci95_low')}, {boot.get('bootstrap_ci95_high')}] "
            f"McNemar n_disc={mc.get('n_discordant')} p_exact={mc.get('p_exact_binomial')}"
        )
    lines += ["", "## Performance (5.15)", ""]
    for k, perf in payload["performance"].items():
        lines.append(
            f"- `{k}`: mean={perf.get('mean_s')}s p50={perf.get('p50_s')}s p95={perf.get('p95_s')}s "
            f"peak_gpu_mb={perf.get('peak_gpu_mem_mb')}"
        )
    lines.append("")
    (OUT / "PHASE5_ABLATION_RESULTS.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {out_json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
