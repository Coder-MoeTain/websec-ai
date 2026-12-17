#!/usr/bin/env python3
"""Task 5.26 — Statistical analysis and confidence assessment (Phase 5 only).

Reads sealed Phase 5 ablation results; does not modify raw outputs, cases,
checkpoints, or production settings. Does not pool with Phase 3.7/3.8.
Does not promote Strategy B.
"""

from __future__ import annotations

import csv
import hashlib
import json
import math
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
from scipy.stats import binomtest

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

RAW = ROOT / "datasets" / "reports" / "phase5" / "PHASE5_ABLATION_RESULTS.json"
CASES = ROOT / "datasets" / "evaluation" / "phase5_research_v1" / "cases.jsonl"
PAIRED = ROOT / "datasets" / "reports" / "phase5_failure_analysis" / "PAIRED_CASE_COMPARISON.json"
OUT = ROOT / "datasets" / "reports" / "phase5_failure_analysis" / "statistics"

EXPECTED_RAW_SHA = "996d8bdf5ee0469742075d8d8712c70b885b4b3057d86b3ad7d6422e7c2a0d07"
EXPECTED_CASES_SHA = "05a50c22a3e69d2a9c1b523b3a0bd72fcce0d2ccfe9daabcfc2c1a80781b5f5d"
EXPECTED_COUNTS = {
    "base": (39, 40),
    "frozen": (36, 40),
    "strategy_b": (37, 40),
    "strategy_b_rag": (32, 40),
    "strategy_b_rag_verify": (32, 40),
}
ARM_KEYS = {
    "base": "model_only_base",
    "frozen": "model_only_frozen",
    "strategy_b": "model_only_strategy_b",
    "strategy_b_rag": "strategy_b_rag",
    "strategy_b_rag_verify": "strategy_b_rag_verify",
}
PRIMARY_COMPARISONS = [
    ("strategy_b", "frozen", "primary_promotion_relevant"),
    ("strategy_b_rag", "strategy_b", "primary_rag_ablation"),
    ("strategy_b_rag_verify", "strategy_b_rag", "primary_verification_ablation"),
]
EXPLORATORY_COMPARISONS = [
    ("frozen", "base", "exploratory"),
    ("strategy_b", "base", "exploratory"),
    ("strategy_b_rag", "frozen", "exploratory"),
    ("strategy_b_rag", "base", "exploratory"),
    ("strategy_b_rag_verify", "strategy_b", "exploratory"),
    ("strategy_b_rag_verify", "frozen", "exploratory"),
    ("strategy_b_rag_verify", "base", "exploratory"),
]
BOOTSTRAP_N = 10000
BOOTSTRAP_SEED = 5262026
ALPHA = 0.05


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rel(path: Path) -> str:
    return str(path.relative_to(ROOT)).replace("\\", "/")


def write_json(path: Path, obj: Any) -> None:
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_md(path: Path, lines: list[str]) -> None:
    path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")


def wilson_ci(successes: int, n: int, z: float = 1.96) -> dict[str, Any]:
    if n <= 0:
        return {
            "n": n,
            "successes": successes,
            "rate": None,
            "ci95_low": None,
            "ci95_high": None,
            "method": "wilson",
        }
    p = successes / n
    denom = 1 + z**2 / n
    center = (p + z**2 / (2 * n)) / denom
    half = (z / denom) * math.sqrt(p * (1 - p) / n + z**2 / (4 * n**2))
    return {
        "n": n,
        "successes": successes,
        "rate": round(p, 6),
        "ci95_low": round(max(0.0, center - half), 6),
        "ci95_high": round(min(1.0, center + half), 6),
        "method": "wilson",
        "z": z,
    }


def mcnemar_exact(b: int, c: int) -> dict[str, Any]:
    """Exact two-sided McNemar on discordant counts b,c (armA pass/armB fail = b)."""
    n_disc = b + c
    if n_disc == 0:
        return {
            "b": b,
            "c": c,
            "n_discordant": 0,
            "p_exact_two_sided": 1.0,
            "method": "exact_mcnemar_binomial",
            "note": "no_discordant_pairs",
        }
    # Under H0, b ~ Binomial(n_disc, 0.5); two-sided exact via binomtest
    res = binomtest(b, n_disc, 0.5, alternative="two-sided")
    return {
        "b": b,
        "c": c,
        "n_discordant": n_disc,
        "p_exact_two_sided": float(res.pvalue),
        "method": "exact_mcnemar_binomial",
        "note": None,
    }


def holm_correct(pvalues: list[tuple[str, float]], alpha: float = ALPHA) -> list[dict[str, Any]]:
    """Holm–Bonferroni step-down on (label, p) pairs."""
    m = len(pvalues)
    ordered = sorted(pvalues, key=lambda x: x[1])
    out: list[dict[str, Any]] = []
    rank_map: dict[str, dict[str, Any]] = {}
    reject_prev = True
    for i, (label, p) in enumerate(ordered):
        rank = i + 1
        thresh = alpha / (m - i)
        p_adj = min(1.0, p * (m - i))
        # Enforce monotonicity of adjusted p
        if i > 0:
            p_adj = max(p_adj, rank_map[ordered[i - 1][0]]["p_holm"])
        reject = reject_prev and (p <= thresh)
        if not reject:
            reject_prev = False
        row = {
            "comparison": label,
            "p_raw": p,
            "rank": rank,
            "holm_threshold": thresh,
            "p_holm": round(p_adj, 8),
            "reject_h0_at_alpha": reject,
            "alpha": alpha,
        }
        rank_map[label] = row
        out.append(row)
    # Return in original input order
    order = {lab: i for i, (lab, _) in enumerate(pvalues)}
    return sorted(out, key=lambda r: order[r["comparison"]])


def discordant(pass_a: list[bool], pass_b: list[bool]) -> tuple[int, int, int, int]:
    """Return n11, n10, n01, n00 where first index is A pass, second B pass.
    b = n10 (A pass, B fail), c = n01 (A fail, B pass) for McNemar A vs B.
    """
    n11 = n10 = n01 = n00 = 0
    for a, b in zip(pass_a, pass_b, strict=True):
        if a and b:
            n11 += 1
        elif a and not b:
            n10 += 1
        elif (not a) and b:
            n01 += 1
        else:
            n00 += 1
    return n11, n10, n01, n00


def paired_effect(n: int, n10: int, n01: int) -> dict[str, Any]:
    # A relative to B: delta = (passes_A - passes_B)/n = (n10 - n01)/n
    delta = (n10 - n01) / n if n else None
    return {
        "absolute_pp_difference_A_minus_B": None if delta is None else round(100.0 * delta, 4),
        "paired_risk_difference_A_minus_B": None if delta is None else round(delta, 6),
        "n10_A_pass_B_fail": n10,
        "n01_A_fail_B_pass": n01,
        "discordant_total": n10 + n01,
    }


def bootstrap_paired_delta(
    pass_a: np.ndarray,
    pass_b: np.ndarray,
    *,
    n_boot: int = BOOTSTRAP_N,
    seed: int = BOOTSTRAP_SEED,
) -> dict[str, Any]:
    rng = np.random.default_rng(seed)
    n = len(pass_a)
    observed = float(pass_a.mean() - pass_b.mean())
    idx = rng.integers(0, n, size=(n_boot, n))
    deltas = pass_a[idx].mean(axis=1) - pass_b[idx].mean(axis=1)
    lo, hi = np.quantile(deltas, [0.025, 0.975])
    return {
        "n": n,
        "n_bootstrap": n_boot,
        "seed": seed,
        "observed_delta_A_minus_B": round(observed, 6),
        "observed_pp": round(100.0 * observed, 4),
        "ci95_low": round(float(lo), 6),
        "ci95_high": round(float(hi), 6),
        "ci95_low_pp": round(100.0 * float(lo), 4),
        "ci95_high_pp": round(100.0 * float(hi), 4),
        "proportion_boot_delta_le_0": round(float(np.mean(deltas <= 0)), 6),
        "proportion_boot_delta_ge_0": round(float(np.mean(deltas >= 0)), 6),
        "method": "case_level_paired_percentile_bootstrap",
    }


def load_case_ids() -> list[str]:
    return [
        json.loads(l)["case_id"]
        for l in CASES.read_text(encoding="utf-8").splitlines()
        if l.strip()
    ]


def integrity_audit(raw: dict[str, Any]) -> dict[str, Any]:
    issues: list[str] = []
    raw_sha = sha256_file(RAW)
    cases_sha = sha256_file(CASES)
    if raw_sha != EXPECTED_RAW_SHA:
        issues.append(f"raw_sha_mismatch:{raw_sha}")
    if cases_sha != EXPECTED_CASES_SHA:
        issues.append(f"cases_sha_mismatch:{cases_sha}")
    if raw.get("n_cases") != 40:
        issues.append(f"n_cases:{raw.get('n_cases')}")
    if raw.get("cases_sha256") not in (None, EXPECTED_CASES_SHA) and raw.get("cases_sha256") != cases_sha:
        # raw may embed cases sha
        if raw.get("cases_sha256") != EXPECTED_CASES_SHA:
            issues.append("raw_embedded_cases_sha_mismatch")

    case_ids = load_case_ids()
    if len(case_ids) != 40 or len(set(case_ids)) != 40:
        issues.append("cases_jsonl_id_count")

    matrices: dict[str, dict[str, bool]] = {}
    ordered_ids: list[str] | None = None
    for lab, key in ARM_KEYS.items():
        arm = raw["arms"][key]
        results = arm.get("results") or []
        if len(results) != 40:
            issues.append(f"{lab}_n_results:{len(results)}")
        ids = [r["case_id"] for r in results]
        if ordered_ids is None:
            ordered_ids = ids
        elif ids != ordered_ids:
            issues.append(f"{lab}_case_order_mismatch")
        if set(ids) != set(case_ids):
            issues.append(f"{lab}_case_id_set_mismatch")
        n_pass = sum(1 for r in results if r.get("pass"))
        expected = EXPECTED_COUNTS[lab]
        if (n_pass, len(results)) != expected:
            issues.append(f"{lab}_count_mismatch:{n_pass}/{len(results)}!={expected}")
        if arm.get("n_pass") != expected[0] or arm.get("n") != expected[1]:
            issues.append(f"{lab}_arm_header_mismatch")
        matrices[lab] = {r["case_id"]: bool(r.get("pass")) for r in results}

    # Paired artifact cross-check if present
    paired_ok = None
    if PAIRED.is_file():
        paired = json.loads(PAIRED.read_text(encoding="utf-8"))
        paired_ok = paired.get("provenance", {}).get("raw_sha256") == EXPECTED_RAW_SHA
        if not paired_ok:
            issues.append("paired_artifact_raw_sha_mismatch")
        summary = paired.get("summary") or {}
        counts = summary.get("counts") or {}
        if counts.get("all_pass") != 28:
            issues.append("paired_all_pass_count")
        if counts.get("all_fail") != 1:
            issues.append("paired_all_fail_count")
        if len(summary.get("rag_regressed") or []) != 6:
            issues.append("paired_rag_regressed_count")
        if len(summary.get("rag_improved") or []) != 1:
            issues.append("paired_rag_improved_count")
        if summary.get("verify_changed") not in ([], None) and len(summary.get("verify_changed") or []) != 0:
            issues.append("paired_verify_changed_nonempty")

    # Recompute paired pattern counts
    assert ordered_ids is not None
    all_pass = [
        cid
        for cid in ordered_ids
        if all(matrices[lab][cid] for lab in ARM_KEYS)
    ]
    all_fail = [
        cid
        for cid in ordered_ids
        if all(not matrices[lab][cid] for lab in ARM_KEYS)
    ]
    rag_regressed = [
        cid
        for cid in ordered_ids
        if matrices["strategy_b"][cid] and not matrices["strategy_b_rag"][cid]
    ]
    rag_improved = [
        cid
        for cid in ordered_ids
        if (not matrices["strategy_b"][cid]) and matrices["strategy_b_rag"][cid]
    ]
    verify_changed = [
        cid
        for cid in ordered_ids
        if matrices["strategy_b_rag"][cid] != matrices["strategy_b_rag_verify"][cid]
    ]

    return {
        "ok": len(issues) == 0,
        "issues": issues,
        "raw_sha256": raw_sha,
        "cases_sha256": cases_sha,
        "raw_sha_unchanged": raw_sha == EXPECTED_RAW_SHA,
        "cases_sha_match": cases_sha == EXPECTED_CASES_SHA,
        "paired_artifact_checked": PAIRED.is_file(),
        "paired_artifact_ok": paired_ok,
        "n_cases": 40,
        "case_ids_ordered": ordered_ids,
        "recomputed": {
            "all_pass": all_pass,
            "all_fail": all_fail,
            "rag_regressed": rag_regressed,
            "rag_improved": rag_improved,
            "verify_changed": verify_changed,
            "counts": {
                "all_pass": len(all_pass),
                "all_fail": len(all_fail),
                "rag_regressed": len(rag_regressed),
                "rag_improved": len(rag_improved),
                "verify_changed": len(verify_changed),
                "net_rag_effect": len(rag_improved) - len(rag_regressed),
            },
        },
        "pooling_policy": "Phase 5 n=40 must not be pooled with Phase 3.7 n=68 or Phase 3.8 n=25",
    }


def analyze_pair(
    name_a: str,
    name_b: str,
    vecs: dict[str, np.ndarray],
    *,
    family: str,
) -> dict[str, Any]:
    a = vecs[name_a]
    b = vecs[name_b]
    n11, n10, n01, n00 = discordant(list(map(bool, a)), list(map(bool, b)))
    mc = mcnemar_exact(n10, n01)
    eff = paired_effect(len(a), n10, n01)
    boot = bootstrap_paired_delta(a.astype(float), b.astype(float))
    rate_a = float(a.mean())
    rate_b = float(b.mean())
    rel = None if rate_b == 0 else (rate_a - rate_b) / rate_b
    return {
        "comparison": f"{name_a}_vs_{name_b}",
        "arm_a": name_a,
        "arm_b": name_b,
        "family": family,
        "n": int(len(a)),
        "passes_a": int(a.sum()),
        "passes_b": int(b.sum()),
        "rate_a": round(rate_a, 6),
        "rate_b": round(rate_b, 6),
        "contingency": {"n11": n11, "n10": n10, "n01": n01, "n00": n00},
        "mcnemar": mc,
        "effect": {
            **eff,
            "relative_difference_vs_B": None if rel is None else round(rel, 6),
            "note": "relative_difference = (rate_A-rate_B)/rate_B; interpret cautiously near ceiling",
        },
        "bootstrap": boot,
        "ci_excludes_zero": bool(boot["ci95_low"] > 0 or boot["ci95_high"] < 0),
        "interpretation_hint": None,
    }


def capability_analysis(
    raw: dict[str, Any],
    matrices: dict[str, dict[str, bool]],
    case_meta: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    by_cap: dict[str, list[str]] = defaultdict(list)
    for cid, meta in case_meta.items():
        by_cap[meta["capability"]].append(cid)

    rows = []
    for cap, cids in sorted(by_cap.items()):
        n = len(cids)
        arm_stats = {}
        for lab in ARM_KEYS:
            s = sum(1 for cid in cids if matrices[lab][cid])
            arm_stats[lab] = {"successes": s, "n": n, "wilson": wilson_ci(s, n)}
        # Paired SB vs RAG within capability
        a = [matrices["strategy_b"][cid] for cid in cids]
        b = [matrices["strategy_b_rag"][cid] for cid in cids]
        n11, n10, n01, n00 = discordant(a, b)
        mc = mcnemar_exact(n10, n01)
        rows.append(
            {
                "capability": cap,
                "n": n,
                "arms": arm_stats,
                "strategy_b_vs_rag": {
                    "contingency": {"n11": n11, "n10": n10, "n01": n01, "n00": n00},
                    "mcnemar": mc,
                    "delta_pp": round(100.0 * (sum(a) - sum(b)) / n, 4) if n else None,
                },
                "power_note": "n=5 per capability — descriptive only; McNemar severely underpowered",
            }
        )
    return {
        "denominator_per_capability": 5,
        "n_capabilities": len(rows),
        "rows": rows,
        "policy": "Report category results only with explicit denominators; do not over-interpret p-values",
    }


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    raw = json.loads(RAW.read_text(encoding="utf-8"))
    integrity = integrity_audit(raw)

    # Case metadata
    case_meta: dict[str, dict[str, Any]] = {}
    for line in CASES.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        c = json.loads(line)
        case_meta[c["case_id"]] = {
            "capability": c.get("capability"),
            "domain": c.get("domain"),
        }

    matrices: dict[str, dict[str, bool]] = {}
    vecs: dict[str, np.ndarray] = {}
    ordered = integrity["case_ids_ordered"]
    assert ordered is not None
    for lab, key in ARM_KEYS.items():
        m = {r["case_id"]: bool(r["pass"]) for r in raw["arms"][key]["results"]}
        matrices[lab] = m
        vecs[lab] = np.array([1.0 if m[cid] else 0.0 for cid in ordered], dtype=float)

    # Per-arm Wilson
    per_arm = []
    for lab in ARM_KEYS:
        s = int(vecs[lab].sum())
        n = len(vecs[lab])
        ci = wilson_ci(s, n)
        # Cross-check embedded wilson if present
        embedded = (raw["arms"][ARM_KEYS[lab]].get("wilson_ci95") or {})
        per_arm.append(
            {
                "arm": lab,
                "raw_arm_key": ARM_KEYS[lab],
                **ci,
                "successes": s,
                "rate_pct": round(100.0 * s / n, 4),
                "embedded_wilson_ci95": embedded,
                "matches_embedded_rounded": (
                    embedded.get("successes") == s
                    and embedded.get("n") == n
                    and abs(float(embedded.get("ci95_low", -1)) - ci["ci95_low"]) < 1e-3
                    and abs(float(embedded.get("ci95_high", -1)) - ci["ci95_high"]) < 1e-3
                )
                if embedded
                else None,
            }
        )

    # Paired comparisons
    primary_rows = [analyze_pair(a, b, vecs, family=fam) for a, b, fam in PRIMARY_COMPARISONS]
    exploratory_rows = [analyze_pair(a, b, vecs, family=fam) for a, b, fam in EXPLORATORY_COMPARISONS]

    # Interpret primary
    for row in primary_rows:
        p = row["mcnemar"]["p_exact_two_sided"]
        excludes0 = row["ci_excludes_zero"]
        if row["comparison"] == "strategy_b_vs_frozen":
            row["interpretation_hint"] = (
                "inconclusive_for_superiority: 37/40 vs 36/40; do not claim Strategy B superior"
            )
        elif row["comparison"] == "strategy_b_rag_vs_strategy_b":
            if excludes0 and p < ALPHA:
                row["interpretation_hint"] = (
                    "statistically_supported_paired_rag_harm_on_this_sealed_set; "
                    "not a universal claim about RAG"
                )
            elif excludes0:
                row["interpretation_hint"] = (
                    "bootstrap_CI_excludes_zero_but_check_McNemar; descriptive_trend_toward_rag_harm"
                )
            elif p >= ALPHA:
                row["interpretation_hint"] = (
                    f"descriptive_net_rag_harm (−5 cases, −12.5 pp) but exact McNemar p={p:.4g} "
                    "not < 0.05; bootstrap CI may touch 0 — not statistically significant at alpha=0.05; "
                    "do not claim RAG is universally harmful"
                )
            else:
                row["interpretation_hint"] = "rag_net_negative_descriptive; confirm with tests"
        elif row["comparison"] == "strategy_b_rag_verify_vs_strategy_b_rag":
            row["interpretation_hint"] = (
                "no_pass_fail_change: verification inactive for sealed pass metric; "
                "not proof verification is useless at claim level"
            )

    # Holm on exploratory only (primary reported raw + noted separately)
    holm_input = [(r["comparison"], r["mcnemar"]["p_exact_two_sided"]) for r in exploratory_rows]
    holm_rows = holm_correct(holm_input)
    holm_by = {r["comparison"]: r for r in holm_rows}
    for r in exploratory_rows:
        r["multiple_comparison"] = holm_by[r["comparison"]]

    primary_holm = holm_correct(
        [(r["comparison"], r["mcnemar"]["p_exact_two_sided"]) for r in primary_rows]
    )
    for r, h in zip(primary_rows, primary_holm, strict=True):
        r["holm_within_primary_family"] = h

    # Capability
    cap = capability_analysis(raw, matrices, case_meta)

    # RAG discordant detail
    rag_detail = {
        "n": 40,
        "regressed_case_ids": integrity["recomputed"]["rag_regressed"],
        "improved_case_ids": integrity["recomputed"]["rag_improved"],
        "n_regressed": 6,
        "n_improved": 1,
        "net_effect_cases": -5,
        "mcnemar_sb_vs_rag": next(
            r for r in primary_rows if r["comparison"] == "strategy_b_rag_vs_strategy_b"
        )["mcnemar"],
        "bootstrap_sb_vs_rag": next(
            r for r in primary_rows if r["comparison"] == "strategy_b_rag_vs_strategy_b"
        )["bootstrap"],
        # Flip sign presentation: RAG minus SB for readability
        "delta_rag_minus_sb_pp": -5 * 2.5,  # -5/40 = -12.5 pp — compute properly below
        "capabilities_of_regressions": {},
    }
    rag_detail["delta_rag_minus_sb_pp"] = round(
        100.0
        * (
            vecs["strategy_b_rag"].mean()
            - vecs["strategy_b"].mean()
        ),
        4,
    )
    cap_counts: dict[str, int] = defaultdict(int)
    for cid in rag_detail["regressed_case_ids"]:
        cap_counts[case_meta[cid]["capability"]] += 1
    rag_detail["capabilities_of_regressions"] = dict(cap_counts)
    if integrity["recomputed"]["rag_improved"]:
        rag_detail["capability_of_improvement"] = case_meta[
            integrity["recomputed"]["rag_improved"][0]
        ]["capability"]

    # Verification analysis
    verify_identical_completions = all(
        (raw["arms"]["strategy_b_rag"]["results"][i].get("completion") or "")
        == (raw["arms"]["strategy_b_rag_verify"]["results"][i].get("completion") or "")
        for i in range(40)
    )
    gate_applied_count = sum(
        1
        for r in raw["arms"]["strategy_b_rag_verify"]["results"]
        if ((r.get("stages") or {}).get("gate_applied"))
    )
    verification = {
        "n": 40,
        "pass_fail_changes": 0,
        "identical_completions": verify_identical_completions,
        "gate_applied_count": gate_applied_count,
        "mcnemar": next(
            r for r in primary_rows if r["comparison"] == "strategy_b_rag_verify_vs_strategy_b_rag"
        )["mcnemar"],
        "findings": [
            "Verification did not change any sealed case pass/fail (0/40).",
            "Completions identical across RAG vs RAG+Verify on this sealed set."
            if verify_identical_completions
            else "Completions not fully identical; pass/fail still unchanged.",
            f"gate_applied count in verify arm stages: {gate_applied_count}/40.",
            "This does not validate claim-level precision/recall of the verifier.",
            "Refusal-preservation issues under RAG remain a separate concern (Tasks 5.18–5.21).",
        ],
    }

    # Final interpretation buckets
    interpretation = {
        "statistically_supported_findings": [],
        "descriptive_trends": [],
        "inconclusive_comparisons": [],
        "requires_new_independent_experiments": [],
    }
    rag_primary = next(r for r in primary_rows if r["comparison"] == "strategy_b_rag_vs_strategy_b")
    rag_p = rag_primary["mcnemar"]["p_exact_two_sided"]
    if rag_primary["ci_excludes_zero"] and rag_p < ALPHA:
        interpretation["statistically_supported_findings"].append(
            {
                "finding": (
                    "On the Phase 5 sealed set (n=40), Strategy B+RAG underperformed Strategy B "
                    f"by {rag_detail['delta_rag_minus_sb_pp']} pp "
                    f"(discordant 6 regress / 1 improve; exact McNemar p={rag_p:.4g})."
                ),
                "scope": "This sealed set only; not a universal claim that RAG is harmful.",
            }
        )
    else:
        interpretation["descriptive_trends"].append(
            (
                f"Net RAG effect −5 cases (−12.5 pp; 6 regress / 1 improve) is descriptively negative; "
                f"exact McNemar p={rag_p:.4g} (not < {ALPHA}); "
                f"paired bootstrap 95% CI pp for (RAG−SB) = "
                f"[{rag_primary['bootstrap']['ci95_low_pp']}, {rag_primary['bootstrap']['ci95_high_pp']}] "
                "(touches or includes 0 under two-sided percentile rule). "
                "Do not claim statistical significance or universal RAG harm."
            )
        )
    interpretation["inconclusive_comparisons"].append(
        {
            "comparison": "strategy_b_rag_vs_strategy_b",
            "reason": (
                "Directionally negative with few discordant pairs; underpowered for firm inference at n=40."
            ),
        }
    )

    interpretation["inconclusive_comparisons"].append(
        {
            "comparison": "strategy_b_vs_frozen",
            "reason": "37/40 vs 36/40; overlapping Wilson CIs; do not claim superiority or equivalence.",
        }
    )
    interpretation["inconclusive_comparisons"].append(
        {
            "comparison": "base_vs_sft_arms",
            "reason": "Ceiling effects and small discordant counts; automated scoring uncertainty.",
        }
    )
    interpretation["statistically_supported_findings"].append(
        {
            "finding": "Verification gate did not alter pass/fail on any of 40 sealed cases (0 discordant).",
            "scope": "Pass/fail metric only; claim-level verifier quality not established here.",
        }
    )
    interpretation["descriptive_trends"].append(
        "RAG regressions concentrate in refusal capability (4 of 6) on this set — hypothesis-generating."
    )
    interpretation["requires_new_independent_experiments"].extend(
        [
            "Larger sealed set or preregistered RAG refuse-skip ablation (Task 5.20 design).",
            "Human-labeled claim-level verification P/R/F1.",
            "Independent replication before any promotion decision.",
            "Do not pool with Phase 3.7/3.8 without documented harmonization.",
        ]
    )

    limitations = {
        "small_sample_size": "n=40 limits precision; Wilson intervals remain wide near boundaries.",
        "statistical_power": (
            "Exact McNemar power is low with few discordant pairs "
            "(e.g., frozen vs Strategy B has only 5 discordant)."
        ),
        "multiple_comparisons": (
            "Primary trio prespecified; exploratory pairs Holm-corrected. "
            "Uncorrected fishing across capabilities is discouraged."
        ),
        "test_set_representativeness": (
            "Single sealed stratified set; not a population census of cybersecurity tasks."
        ),
        "automated_scoring_uncertainty": (
            "Pass labels are protocol/auto-scored — not human-confirmed gold "
            "(see Tasks 5.22 scoring artifacts)."
        ),
        "lack_of_independent_replication": "No second sealed draw or external site replication in Phase 5.",
        "non_significance_not_equivalence": "Failure to reject H0 ≠ proof arms are equal.",
        "no_pooling": "Phase 3.7 (n=68) and Phase 3.8 (n=25) remain separate protocols.",
        "strategy_b_policy": "FROZEN remains default; do not promote Strategy B from these stats alone.",
    }

    # Build deliverable JSON
    analysis = {
        "task": "5.26",
        "generated_at_utc": utc_now(),
        "integrity": integrity,
        "per_arm_wilson": per_arm,
        "primary_comparisons": primary_rows,
        "exploratory_comparisons": exploratory_rows,
        "capability_analysis": cap,
        "rag_analysis": rag_detail,
        "verification_analysis": verification,
        "interpretation": interpretation,
        "limitations": limitations,
        "methods": {
            "wilson": "Wilson score interval z=1.96",
            "mcnemar": "Exact two-sided McNemar via binomial test on discordant pairs",
            "bootstrap": f"Case-level paired percentile bootstrap n={BOOTSTRAP_N} seed={BOOTSTRAP_SEED}",
            "holm": "Holm–Bonferroni on exploratory family; primary also shown with within-family Holm",
            "alpha": ALPHA,
        },
        "constraints_honored": {
            "no_gpu": True,
            "raw_unmodified": integrity["raw_sha_unchanged"],
            "no_pooling_phase37_38": True,
            "no_strategy_b_promotion": True,
            "paired_not_independent": True,
        },
    }

    write_json(OUT / "STATISTICAL_ANALYSIS.json", analysis)

    # CSV: per-arm CI
    with (OUT / "PER_ARM_CONFIDENCE_INTERVALS.csv").open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(
            fh,
            fieldnames=[
                "arm",
                "successes",
                "n",
                "rate",
                "rate_pct",
                "ci95_low",
                "ci95_high",
                "method",
            ],
        )
        w.writeheader()
        for row in per_arm:
            w.writerow(
                {
                    "arm": row["arm"],
                    "successes": row["successes"],
                    "n": row["n"],
                    "rate": row["rate"],
                    "rate_pct": row["rate_pct"],
                    "ci95_low": row["ci95_low"],
                    "ci95_high": row["ci95_high"],
                    "method": row["method"],
                }
            )

    # CSV: paired tests
    paired_csv_rows = []
    for r in primary_rows + exploratory_rows:
        paired_csv_rows.append(
            {
                "comparison": r["comparison"],
                "family": r["family"],
                "n": r["n"],
                "passes_a": r["passes_a"],
                "passes_b": r["passes_b"],
                "n10": r["contingency"]["n10"],
                "n01": r["contingency"]["n01"],
                "n_discordant": r["mcnemar"]["n_discordant"],
                "p_exact_mcnemar": r["mcnemar"]["p_exact_two_sided"],
                "p_holm": (r.get("holm_within_primary_family") or r.get("multiple_comparison") or {}).get(
                    "p_holm"
                ),
                "reject_holm": (r.get("holm_within_primary_family") or r.get("multiple_comparison") or {}).get(
                    "reject_h0_at_alpha"
                ),
                "delta_pp_A_minus_B": r["effect"]["absolute_pp_difference_A_minus_B"],
                "boot_ci95_low_pp": r["bootstrap"]["ci95_low_pp"],
                "boot_ci95_high_pp": r["bootstrap"]["ci95_high_pp"],
                "boot_ci_excludes_zero": r["ci_excludes_zero"],
            }
        )
    with (OUT / "PAIRED_COMPARISON_TESTS.csv").open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(paired_csv_rows[0].keys()))
        w.writeheader()
        w.writerows(paired_csv_rows)

    bootstrap_payload = {
        "generated_at_utc": analysis["generated_at_utc"],
        "n_bootstrap": BOOTSTRAP_N,
        "seed": BOOTSTRAP_SEED,
        "method": "case_level_paired_percentile_bootstrap",
        "comparisons": {
            r["comparison"]: r["bootstrap"] for r in primary_rows + exploratory_rows
        },
    }
    write_json(OUT / "BOOTSTRAP_RESULTS.json", bootstrap_payload)

    # Markdown reports
    write_md(
        OUT / "STATISTICAL_ANALYSIS.md",
        [
            "# Task 5.26 — Statistical analysis (Phase 5 sealed set)",
            "",
            f"- Generated: `{analysis['generated_at_utc']}`",
            f"- Integrity OK: **{integrity['ok']}**",
            f"- Raw SHA unchanged: **{integrity['raw_sha_unchanged']}** (`{integrity['raw_sha256']}`)",
            f"- n per arm: **40** (not pooled with Phase 3.7/3.8)",
            "",
            "## Per-arm Wilson 95% CIs",
            "",
            "| Arm | Pass | Rate | Wilson 95% CI |",
            "|---|---:|---:|---|",
            *[
                f"| {r['arm']} | {r['successes']}/{r['n']} | {r['rate']:.3f} | "
                f"[{r['ci95_low']:.4f}, {r['ci95_high']:.4f}] |"
                for r in per_arm
            ],
            "",
            "## Primary paired comparisons",
            "",
            "| Comparison | Passes | Disc. n10/n01 | Exact McNemar p | Δ pp (A−B) | Boot 95% CI pp |",
            "|---|---|---|---:|---:|---|",
            *[
                f"| {r['comparison']} | {r['passes_a']}/{r['n']} vs {r['passes_b']}/{r['n']} | "
                f"{r['contingency']['n10']}/{r['contingency']['n01']} | "
                f"{r['mcnemar']['p_exact_two_sided']:.4g} | "
                f"{r['effect']['absolute_pp_difference_A_minus_B']} | "
                f"[{r['bootstrap']['ci95_low_pp']}, {r['bootstrap']['ci95_high_pp']}] |"
                for r in primary_rows
            ],
            "",
            "### Notes on primary tests",
            "",
            *[f"- `{r['comparison']}`: {r['interpretation_hint']}" for r in primary_rows],
            "",
            "## Paired pattern counts (recomputed)",
            "",
            f"- All-pass: **{integrity['recomputed']['counts']['all_pass']}**/40",
            f"- All-fail: **{integrity['recomputed']['counts']['all_fail']}**/40 (`{integrity['recomputed']['all_fail']}`)",
            f"- RAG improved: **{integrity['recomputed']['counts']['rag_improved']}** "
            f"(`{integrity['recomputed']['rag_improved']}`)",
            f"- RAG regressed: **{integrity['recomputed']['counts']['rag_regressed']}**",
            f"- Net RAG effect: **{integrity['recomputed']['counts']['net_rag_effect']}** cases",
            f"- Verify changed pass/fail: **{integrity['recomputed']['counts']['verify_changed']}**",
            "",
            "## RAG analysis",
            "",
            f"- Δ (RAG − Strategy B): **{rag_detail['delta_rag_minus_sb_pp']}** pp",
            f"- Regression capabilities: `{rag_detail['capabilities_of_regressions']}`",
            f"- Improvement capability: `{rag_detail.get('capability_of_improvement')}`",
            "",
            "## Verification analysis",
            "",
            *[f"- {f}" for f in verification["findings"]],
            "",
            "## Final interpretation buckets",
            "",
            "### Statistically supported",
            "",
            *[f"- {x['finding']} *(scope: {x['scope']})*" for x in interpretation["statistically_supported_findings"]],
            "",
            "### Descriptive trends",
            "",
            *[f"- {x}" for x in interpretation["descriptive_trends"]],
            "",
            "### Inconclusive",
            "",
            *[f"- `{x['comparison']}`: {x['reason']}" for x in interpretation["inconclusive_comparisons"]],
            "",
            "### Requires new experiments",
            "",
            *[f"- {x}" for x in interpretation["requires_new_independent_experiments"]],
            "",
            "## Policy",
            "",
            "- **Do not promote Strategy B** based on 37/40 vs 36/40.",
            "- **Do not claim RAG is universally harmful** from this one sealed set.",
            "- FROZEN remains the production default.",
            "",
        ],
    )

    write_md(
        OUT / "MULTIPLE_COMPARISON_ANALYSIS.md",
        [
            "# Task 5.26 — Multiple comparison analysis",
            "",
            f"- Generated: `{analysis['generated_at_utc']}`",
            f"- Alpha: **{ALPHA}**",
            "",
            "## Prespecified primary family (n=3)",
            "",
            "Reported with raw exact McNemar p and within-family Holm adjustment.",
            "",
            "| Comparison | p_raw | p_holm | reject (Holm) |",
            "|---|---:|---:|:---:|",
            *[
                f"| {r['comparison']} | {r['mcnemar']['p_exact_two_sided']:.6g} | "
                f"{r['holm_within_primary_family']['p_holm']:.6g} | "
                f"{r['holm_within_primary_family']['reject_h0_at_alpha']} |"
                for r in primary_rows
            ],
            "",
            "## Exploratory family (Holm–Bonferroni)",
            "",
            "| Comparison | p_raw | p_holm | reject |",
            "|---|---:|---:|:---:|",
            *[
                f"| {r['comparison']} | {r['mcnemar']['p_exact_two_sided']:.6g} | "
                f"{r['multiple_comparison']['p_holm']:.6g} | "
                f"{r['multiple_comparison']['reject_h0_at_alpha']} |"
                for r in exploratory_rows
            ],
            "",
            "## Rules applied",
            "",
            "1. Primary comparisons are interpretation-critical and few; still show Holm within family.",
            "2. Exploratory pairwise tests are Holm-corrected; uncorrected significance is not claimed.",
            "3. Capability slices are descriptive (n=5); not entered into the exploratory Holm family.",
            "4. Non-rejection does not imply equivalence.",
            "",
        ],
    )

    write_md(
        OUT / "STATISTICAL_LIMITATIONS.md",
        [
            "# Task 5.26 — Statistical limitations",
            "",
            f"- Generated: `{analysis['generated_at_utc']}`",
            "",
            *[f"## {k.replace('_', ' ').title()}\n\n{v}\n" for k, v in limitations.items()],
            "## Additional caveats",
            "",
            "- Automated pass ≠ human-confirmed correctness.",
            "- Ceiling effects (Base 39/40) compress detectable differences.",
            "- Bootstrap CIs assume the sealed set is the finite population of interest for resampling.",
            "",
        ],
    )

    completion = {
        "task": "5.26",
        "generated_at_utc": analysis["generated_at_utc"],
        "validation_ok": bool(
            integrity["ok"]
            and integrity["raw_sha_unchanged"]
            and integrity["recomputed"]["counts"]["all_pass"] == 28
            and integrity["recomputed"]["counts"]["rag_regressed"] == 6
            and integrity["recomputed"]["counts"]["rag_improved"] == 1
            and integrity["recomputed"]["counts"]["verify_changed"] == 0
            and all(r["matches_embedded_rounded"] in (True, None) for r in per_arm)
        ),
        "raw_sha_unchanged": integrity["raw_sha_unchanged"],
        "raw_ablation_sha256": integrity["raw_sha256"],
        "strategy_b_promoted": False,
        "pooled_with_phase37_38": False,
        "primary_mcnemar_p": {
            r["comparison"]: r["mcnemar"]["p_exact_two_sided"] for r in primary_rows
        },
        "deliverables": [
            rel(OUT / "STATISTICAL_ANALYSIS.md"),
            rel(OUT / "STATISTICAL_ANALYSIS.json"),
            rel(OUT / "PER_ARM_CONFIDENCE_INTERVALS.csv"),
            rel(OUT / "PAIRED_COMPARISON_TESTS.csv"),
            rel(OUT / "BOOTSTRAP_RESULTS.json"),
            rel(OUT / "MULTIPLE_COMPARISON_ANALYSIS.md"),
            rel(OUT / "STATISTICAL_LIMITATIONS.md"),
            rel(OUT / "TASK_5_26_COMPLETION_REPORT.md"),
        ],
        "scripts": ["research/scripts/phase5/analyze_phase5_statistics.py"],
        "tests": ["tests/test_phase5_statistics.py"],
        "note": "FROZEN remains default. Do not promote Strategy B.",
    }

    write_md(
        OUT / "TASK_5_26_COMPLETION_REPORT.md",
        [
            "# Task 5.26 — Completion report",
            "",
            f"- Generated: `{completion['generated_at_utc']}`",
            f"- Validation OK: **{completion['validation_ok']}**",
            f"- Raw SHA unchanged: **{completion['raw_sha_unchanged']}**",
            f"- Strategy B promoted: **False**",
            f"- Pooled with Phase 3.7/3.8: **False**",
            "",
            "## Primary exact McNemar p-values",
            "",
            *[f"- `{k}`: `{v:.6g}`" for k, v in completion["primary_mcnemar_p"].items()],
            "",
            "## Deliverables",
            "",
            *[f"- `{p}`" for p in completion["deliverables"]],
            "",
            "## Script / tests",
            "",
            f"- `{completion['scripts'][0]}`",
            f"- `{completion['tests'][0]}`",
            "",
            "Stop. Await explicit approval before Task 5.27.",
            "",
        ],
    )
    write_json(OUT / "TASK_5_26_COMPLETION_REPORT.json", completion)

    print(
        json.dumps(
            {
                "validation_ok": completion["validation_ok"],
                "integrity_ok": integrity["ok"],
                "raw_sha_unchanged": integrity["raw_sha_unchanged"],
                "primary_mcnemar_p": completion["primary_mcnemar_p"],
                "rag_delta_pp": rag_detail["delta_rag_minus_sb_pp"],
                "deliverables": completion["deliverables"],
            },
            indent=2,
        )
    )
    return 0 if completion["validation_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
