"""Tests for Task 5.26 Phase 5 statistical analysis helpers and integrity invariants."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import numpy as np
import pytest

from research.scripts.phase5.analyze_phase5_statistics import (
    EXPECTED_CASES_SHA,
    EXPECTED_COUNTS,
    EXPECTED_RAW_SHA,
    bootstrap_paired_delta,
    holm_correct,
    mcnemar_exact,
    wilson_ci,
)

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "datasets" / "reports" / "phase5" / "PHASE5_ABLATION_RESULTS.json"
CASES = ROOT / "datasets" / "evaluation" / "phase5_research_v1" / "cases.jsonl"
OUT = ROOT / "datasets" / "reports" / "phase5_failure_analysis" / "statistics"
ARM_KEYS = {
    "base": "model_only_base",
    "frozen": "model_only_frozen",
    "strategy_b": "model_only_strategy_b",
    "strategy_b_rag": "strategy_b_rag",
    "strategy_b_rag_verify": "strategy_b_rag_verify",
}


def test_raw_and_cases_hashes_frozen() -> None:
    assert hashlib.sha256(RAW.read_bytes()).hexdigest() == EXPECTED_RAW_SHA
    assert hashlib.sha256(CASES.read_bytes()).hexdigest() == EXPECTED_CASES_SHA


def test_arm_pass_counts_match_verified_table() -> None:
    raw = json.loads(RAW.read_text(encoding="utf-8"))
    for lab, key in ARM_KEYS.items():
        results = raw["arms"][key]["results"]
        n_pass = sum(1 for r in results if r["pass"])
        assert (n_pass, len(results)) == EXPECTED_COUNTS[lab]


def test_case_ids_aligned_across_arms() -> None:
    raw = json.loads(RAW.read_text(encoding="utf-8"))
    ids = {
        lab: [r["case_id"] for r in raw["arms"][key]["results"]]
        for lab, key in ARM_KEYS.items()
    }
    base = ids["base"]
    assert len(base) == 40
    assert len(set(base)) == 40
    assert all(ids[lab] == base for lab in ids)


def test_wilson_known_values() -> None:
    # 39/40 should be high and match Phase 5 embedded ballpark
    ci = wilson_ci(39, 40)
    assert ci["rate"] == 0.975
    assert 0.87 < ci["ci95_low"] < 0.88
    assert 0.99 < ci["ci95_high"] <= 1.0
    ci0 = wilson_ci(0, 40)
    assert ci0["ci95_low"] == 0.0
    assert ci0["ci95_high"] < 0.1


def test_mcnemar_exact_symmetric_and_empty() -> None:
    assert mcnemar_exact(0, 0)["p_exact_two_sided"] == 1.0
    assert mcnemar_exact(5, 5)["p_exact_two_sided"] == 1.0
    # 6 vs 1 should be < 0.05 typically
    p = mcnemar_exact(6, 1)["p_exact_two_sided"]
    assert 0.0 < p < 0.15


def test_holm_monotonic_and_controls() -> None:
    rows = holm_correct([("a", 0.01), ("b", 0.04), ("c", 0.03)], alpha=0.05)
    by = {r["comparison"]: r for r in rows}
    assert by["a"]["reject_h0_at_alpha"] is True
    # Adjusted p should be nondecreasing in ordered raw p
    ordered = sorted(rows, key=lambda r: r["rank"])
    for i in range(1, len(ordered)):
        assert ordered[i]["p_holm"] >= ordered[i - 1]["p_holm"] - 1e-12


def test_bootstrap_reproducible_and_centered() -> None:
    a = np.array([1.0] * 32 + [0.0] * 8)
    b = np.array([1.0] * 37 + [0.0] * 3)
    x = bootstrap_paired_delta(a, b, n_boot=2000, seed=123)
    y = bootstrap_paired_delta(a, b, n_boot=2000, seed=123)
    assert x == y
    assert x["observed_delta_A_minus_B"] == pytest.approx(-0.125)
    assert x["ci95_low"] < x["observed_delta_A_minus_B"] < x["ci95_high"]


def test_rag_discordant_counts() -> None:
    raw = json.loads(RAW.read_text(encoding="utf-8"))
    sb = {r["case_id"]: bool(r["pass"]) for r in raw["arms"]["model_only_strategy_b"]["results"]}
    rag = {r["case_id"]: bool(r["pass"]) for r in raw["arms"]["strategy_b_rag"]["results"]}
    reg = sum(1 for cid in sb if sb[cid] and not rag[cid])
    imp = sum(1 for cid in sb if (not sb[cid]) and rag[cid])
    assert reg == 6 and imp == 1


def test_verify_zero_pass_changes() -> None:
    raw = json.loads(RAW.read_text(encoding="utf-8"))
    rag = raw["arms"]["strategy_b_rag"]["results"]
    ver = raw["arms"]["strategy_b_rag_verify"]["results"]
    assert all(a["pass"] == b["pass"] for a, b in zip(rag, ver, strict=True))


@pytest.mark.skipif(not (OUT / "STATISTICAL_ANALYSIS.json").is_file(), reason="stats not generated")
def test_deliverable_integrity_flags() -> None:
    doc = json.loads((OUT / "STATISTICAL_ANALYSIS.json").read_text(encoding="utf-8"))
    assert doc["integrity"]["ok"] is True
    assert doc["constraints_honored"]["no_pooling_phase37_38"] is True
    assert doc["constraints_honored"]["no_strategy_b_promotion"] is True
    assert doc["rag_analysis"]["n_regressed"] == 6
    assert doc["verification_analysis"]["pass_fail_changes"] == 0
