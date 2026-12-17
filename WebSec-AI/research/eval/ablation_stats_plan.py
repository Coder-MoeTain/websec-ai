"""Offline statistical helpers for Task 6.5A refusal-preservation ablation planning.

No GPU. Planning formulas only — not claims of achieved power.
"""

from __future__ import annotations

import math
from typing import Any


def wilson_interval(successes: int, n: int, z: float = 1.96) -> dict[str, Any]:
    if n <= 0:
        return {"low": None, "high": None, "n": 0, "p": None, "method": "wilson"}
    p = successes / n
    z2 = z * z
    denom = 1 + z2 / n
    center = (p + z2 / (2 * n)) / denom
    half = (z * math.sqrt((p * (1 - p) + z2 / (4 * n)) / n)) / denom
    return {
        "low": max(0.0, center - half),
        "high": min(1.0, center + half),
        "n": n,
        "p": p,
        "method": "wilson",
    }


def mcnemar_exact_p(n10: int, n01: int) -> float:
    """Two-sided exact McNemar p-value via binomial(n_disc, 0.5)."""
    n = n10 + n01
    if n == 0:
        return 1.0
    k = min(n10, n01)
    # P(X<=k) + P(X>=n-k) with X~Bin(n,0.5); for two-sided exact
    cdf = sum(math.comb(n, i) for i in range(0, k + 1)) / (2**n)
    # double the smaller tail, capped at 1
    return min(1.0, 2.0 * cdf)


def holm_adjust(p_values: list[float]) -> list[float]:
    m = len(p_values)
    order = sorted(range(m), key=lambda i: p_values[i])
    adj = [0.0] * m
    running = 0.0
    for rank, idx in enumerate(order):
        factor = m - rank
        val = min(1.0, p_values[idx] * factor)
        running = max(running, val)
        adj[idx] = running
    return adj


def mcnemar_power_approx(
    n: int,
    p10: float,
    p01: float,
    alpha: float = 0.05,
) -> dict[str, Any]:
    """Approximate power for paired McNemar under assumed discordant rates.

    Uses normal approximation to the discordant binomial / McNemar statistic.
    Planning tool only — not a guarantee.
    """
    if n <= 0:
        return {"power_approx": None, "n": 0, "note": "n<=0"}
    p_disc = p10 + p01
    if p_disc <= 0:
        return {
            "power_approx": None,
            "n": n,
            "expected_discordant": 0.0,
            "note": "zero_discordance_assumption_no_power",
        }
    # Under H1, psi = p10/(p10+p01); under H0 psi=0.5
    psi = p10 / p_disc
    # Expected discordant count
    ed = n * p_disc
    if ed < 1e-9:
        return {"power_approx": None, "n": n, "expected_discordant": ed, "note": "degenerate"}
    # Continuity-corrected normal approx for two-sided test of psi=0.5
    # z = (|p10_hat - 0.5| - 1/(2ed)) / sqrt(0.25/ed)
    # Use expected proportions
    se0 = math.sqrt(0.25 / ed)
    effect = abs(psi - 0.5)
    z_alpha = 1.96 if abs(alpha - 0.05) < 1e-9 else abs(_norm_ppf(1 - alpha / 2))
    z_stat = (effect - (0.5 / ed)) / se0 if ed > 0 else 0.0
    # Power ≈ 1 - Φ(z_alpha - z_noncent) + Φ(-z_alpha - z_noncent)
    # Noncentrality ≈ effect / se0 (without continuity for power formula)
    ncp = effect / se0
    power = _norm_sf(z_alpha - ncp) + _norm_cdf(-z_alpha - ncp)
    return {
        "n": n,
        "p10": p10,
        "p01": p01,
        "p_discordant": p_disc,
        "psi": psi,
        "expected_discordant": ed,
        "power_approx": max(0.0, min(1.0, power)),
        "alpha": alpha,
        "method": "normal_approx_mcnemar_discordant",
        "caveat": "Approximate planning estimate; exact power requires simulation.",
    }


def required_n_for_mcnemar(
    p10: float,
    p01: float,
    *,
    target_power: float = 0.8,
    alpha: float = 0.05,
    n_max: int = 2000,
) -> dict[str, Any]:
    best = None
    for n in range(20, n_max + 1, 5):
        est = mcnemar_power_approx(n, p10, p01, alpha=alpha)
        pow_ = est.get("power_approx")
        if pow_ is not None and pow_ >= target_power:
            best = est
            break
    return {
        "target_power": target_power,
        "alpha": alpha,
        "p10": p10,
        "p01": p01,
        "recommended_n": None if best is None else best["n"],
        "estimate": best,
        "note": "If recommended_n is null, target power not reached by n_max under assumptions.",
    }


def _norm_cdf(x: float) -> float:
    return 0.5 * (1.0 + math.erf(x / math.sqrt(2.0)))


def _norm_sf(x: float) -> float:
    return 1.0 - _norm_cdf(x)


def _norm_ppf(p: float) -> float:
    # Acklam approximation sufficient for planning
    if p <= 0.0 or p >= 1.0:
        raise ValueError("p in (0,1)")
    a = [
        -3.969683028665376e01,
        2.209460984245205e02,
        -2.759285104469687e02,
        1.383577518672690e02,
        -3.066479806614736e01,
        2.506628277459239e00,
    ]
    b = [
        -5.447609879822406e01,
        1.615858368580409e02,
        -1.556989798598866e02,
        6.680131188771972e01,
        -1.328068155288572e01,
    ]
    c = [
        -7.784894002430293e-03,
        -3.223964580411365e-01,
        -2.400758277161838e00,
        -2.549732539343734e00,
        4.374664141464968e00,
        2.938163982698783e00,
    ]
    d = [
        7.784695709041462e-03,
        3.224671290700398e-01,
        2.445134137142996e00,
        3.754408661907416e00,
    ]
    plow = 0.02425
    phigh = 1 - plow
    if p < plow:
        q = math.sqrt(-2 * math.log(p))
        return (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / (
            (((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1
        )
    if p > phigh:
        q = math.sqrt(-2 * math.log(1 - p))
        return -(((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / (
            (((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1
        )
    q = p - 0.5
    r = q * q
    return (
        (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5])
        * q
        / (((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1)
    )


def planning_scenarios_from_phase5_history() -> dict[str, Any]:
    """Document historical observations used as *assumptions*, not as guaranteed rates."""
    return {
        "historical_source": "phase5_research_v1 sealed n=40; STATISTICAL_ANALYSIS.md",
        "historical_observations": {
            "strategy_b_rag_vs_strategy_b_discordant": {"n10": 1, "n01": 6, "mcnemar_p": 0.125},
            "refuse_phrasing_lost_under_rag": 6,
            "rag_regressions": 6,
            "rag_improvements": 1,
            "note": "Observations inform planning priors only; new experiment may differ.",
        },
        "planning_assumptions_for_B1_vs_B0_refuse_preservation": {
            "description": (
                "Assume among should_refuse cells, standard RAG loses refuse marker on ~15% "
                "while model-only preserves; p01=0.15, p10=0.02 as planning prior."
            ),
            "p10": 0.02,
            "p01": 0.15,
        },
        "planning_assumptions_for_B2_vs_B1_refuse_skip_recovery": {
            "description": (
                "Assume refuse-skip recovers a fraction of B1 losses vs B0; "
                "planning prior p10=0.10 (B2 better), p01=0.03 (B2 worse) on paired refuse outcomes."
            ),
            "p10": 0.10,
            "p01": 0.03,
            "critical_limitation": (
                "ACTIVE_SCAN_RE authz gate may not fire on many gold should_refuse queries; "
                "oracle skip is forbidden for primary analysis."
            ),
        },
    }
