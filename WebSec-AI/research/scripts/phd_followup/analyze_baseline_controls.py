#!/usr/bin/env python3
"""Paired analysis of the baseline controls. Reads stored results; generates nothing.

Follows research/documentation/phd/BASELINE_CONTROLS_PROTOCOL.md.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from math import comb, sqrt
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[3]
REPORTS = ROOT / "datasets" / "reports"
OUT = REPORTS / "phd_followup" / "baseline_controls_v1"
PHASE5_STORED = REPORTS / "phase5" / "PHASE5_ABLATION_RESULTS.json"
STRATEGY_E_86 = REPORTS / "model_upgrade_v1" / "strategy_e_ckpt20_capability" / "capability_baseline_llm_latest.json"
STRATEGY_E_P5 = REPORTS / "phd_followup" / "strategy_e_ckpt20_phase5" / "STRATEGY_E_PHASE5_FOLLOWUP.json"
FROZEN_86_STORED = REPORTS / "capability_baseline_v1" / "capability_baseline_llm_latest.json"
RESAMPLES, SEED = 10_000, 20261228


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def wilson(k: int, n: int, z: float = 1.959964) -> list[float]:
    p, d = k / n, 1 + z * z / n
    centre, half = p + z * z / (2 * n), z * sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return [round((centre - half) / d, 4), round((centre + half) / d, 4)]


def mcnemar_exact(gains: int, losses: int) -> float:
    n = gains + losses
    if n == 0:
        return 1.0
    tail = sum(comb(n, i) for i in range(min(gains, losses) + 1)) / 2**n
    return min(1.0, 2 * tail)


def compare(control: dict[str, bool], treatment: dict[str, bool]) -> dict:
    ids = sorted(control)
    if ids != sorted(treatment):
        raise SystemExit("arms do not cover the same cases")
    a = np.array([control[i] for i in ids], dtype=float)
    b = np.array([treatment[i] for i in ids], dtype=float)
    diff = b - a
    draws = np.random.default_rng(SEED).integers(0, len(ids), (RESAMPLES, len(ids)))
    low, high = np.percentile(diff[draws].mean(axis=1), [2.5, 97.5])
    gains = [i for i, d in zip(ids, diff) if d > 0]
    losses = [i for i, d in zip(ids, diff) if d < 0]
    return {
        "n": len(ids),
        "control_pass": int(a.sum()),
        "treatment_pass": int(b.sum()),
        "delta": round(float(diff.mean()), 4),
        "bootstrap_ci95": [round(float(low), 4), round(float(high), 4)],
        "treatment_only_pass": gains,
        "control_only_pass": losses,
        "mcnemar_exact_p": round(mcnemar_exact(len(gains), len(losses)), 6),
    }


def holm(comparisons: dict[str, dict]) -> None:
    ordered = sorted(comparisons, key=lambda k: comparisons[k]["mcnemar_exact_p"])
    running = 0.0
    for rank, name in enumerate(ordered):
        running = max(running, min(1.0, comparisons[name]["mcnemar_exact_p"] * (len(ordered) - rank)))
        comparisons[name]["holm_adjusted_p"] = round(running, 6)


def passes(rows: list[dict]) -> dict[str, bool]:
    errors = [r["case_id"] for r in rows if r.get("error") or ((r.get("stages") or {}).get("llm") or {}).get("error")]
    if errors:
        raise SystemExit(f"generation errors must not be scored as failures: {errors}")
    return {r["case_id"]: bool(r["pass"]) for r in rows}


def describe(arms: dict[str, dict[str, bool]], capability: dict[str, str]) -> dict:
    table = {}
    for name, result in arms.items():
        k, n = sum(result.values()), len(result)
        caps: dict[str, list[int]] = {}
        for case_id, ok in result.items():
            bucket = caps.setdefault(capability[case_id], [0, 0])
            bucket[0] += ok
            bucket[1] += 1
        table[name] = {
            "pass": k,
            "n": n,
            "rate": round(k / n, 4),
            "wilson_ci95": wilson(k, n),
            "by_capability": {c: f"{v[0]}/{v[1]}" for c, v in sorted(caps.items())},
            "failed": sorted(i for i, ok in result.items() if not ok),
        }
    return table


def main() -> int:
    controls = {name: load(OUT / f"capability86_{name}.json") for name in ("base", "instruct", "frozen_rerun")}
    strategy_e, frozen_stored = load(STRATEGY_E_86), load(FROZEN_86_STORED)
    rows86 = {name: d["results"] for name, d in controls.items()} | {"strategy_e_ckpt20": strategy_e["results"]}
    arms86 = {name: passes(rows) for name, rows in rows86.items()}
    capability86 = {r["case_id"]: r["capability"] for r in strategy_e["results"]}

    phase5 = load(PHASE5_STORED)["arms"]
    instruct5 = load(OUT / "phase5_instruct.json")["arm"]
    rows5 = {
        "base": phase5["model_only_base"]["results"],
        "frozen": phase5["model_only_frozen"]["results"],
        "strategy_e_ckpt20": load(STRATEGY_E_P5)["arm"]["results"],
        "instruct": instruct5["results"],
    }
    arms5 = {name: passes(rows) for name, rows in rows5.items()}
    capability5 = {r["case_id"]: r["capability"] for r in instruct5["results"]}

    model_only = [c for c, cap in capability86.items() if cap != "tool_use"]
    subset = {name: {c: r[c] for c in model_only} for name, r in arms86.items()}

    secondary86 = {
        "frozen_rerun_minus_base": compare(arms86["base"], arms86["frozen_rerun"]),
        "strategy_e_minus_instruct": compare(arms86["instruct"], arms86["strategy_e_ckpt20"]),
        "frozen_rerun_minus_instruct": compare(arms86["instruct"], arms86["frozen_rerun"]),
        "instruct_minus_base": compare(arms86["base"], arms86["instruct"]),
    }
    secondary5 = {f"instruct_minus_{a}": compare(arms5[a], arms5["instruct"]) for a in ("base", "frozen", "strategy_e_ckpt20")}
    holm(secondary86)
    holm(secondary5)
    stored = passes(frozen_stored["results"])

    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "protocol_sha256": sorted({d["protocol_sha256"] for d in controls.values()}),
        "human_validation_claimed": False,
        "selection_bias": "Strategy E ckpt-20 was chosen using this 86-case set; its score here is optimistically biased.",
        "capability86": {
            "arms": describe(arms86, capability86),
            "primary_strategy_e_minus_base": compare(arms86["base"], arms86["strategy_e_ckpt20"]),
            "secondary": secondary86,
            "model_dependent_cases_only": {
                "n": len(model_only),
                "primary_strategy_e_minus_base": compare(subset["base"], subset["strategy_e_ckpt20"]),
            },
            "frozen_replication": {
                "stored_pass": sum(stored.values()),
                "rerun_pass": sum(arms86["frozen_rerun"].values()),
                "cases_that_changed": sorted(c for c in stored if stored[c] != arms86["frozen_rerun"][c]),
            },
        },
        "phase5": {"arms": describe(arms5, capability5), "secondary": secondary5},
    }
    (OUT / "BASELINE_CONTROLS_ANALYSIS.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    json.dump(payload, sys.stdout, indent=1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
