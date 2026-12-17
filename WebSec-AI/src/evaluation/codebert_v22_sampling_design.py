"""Audit archived context scores and plan prospective family counts without holdout data."""

import argparse
import hashlib
import json
from math import sqrt
from pathlib import Path
import platform

import numpy as np

from src.paths import ROOT


def _read(path):
    raw = path.read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def trace_diagnostics(trace, cutoff, tolerance):
    buckets = {key: {"rows": 0, "positives": 0, "head_negative": 0, "head_negative_long": 0,
                     "higher_max_score": 0, "head_to_max_positive": 0, "head_to_max_negative": 0}
               for key in ("all", "long", "short")}
    drift, changes, ties, legacy_delta, head_cells = [], [], 0, 0, [0, 0, 0, 0]
    for row in trace["records"]:
        head = row["scores"]["head"]
        maximum = row["scores"]["sliding_max"]
        windows = row["context"]["sliding"]["windows"]
        head_window = row["context"]["head"]["windows"]
        if (len(head_window) != 1 or not windows or head_window[0]["start_char"] != windows[0]["start_char"]
                or head_window[0]["end_char_exclusive"] != windows[0]["end_char_exclusive"]
                or not all(isinstance(v, (int, float)) and 0 <= v <= 1 for v in (head, maximum))
                or abs(head_window[0]["raw_window_probability"] - head) > tolerance
                or abs(max(w["raw_window_probability"] for w in windows) - maximum) > tolerance):
            raise ValueError("Archived policy scores cannot be reconciled with the window evidence.")
        drift.append(abs(windows[0]["raw_window_probability"] - head))
        if drift[-1] > tolerance or maximum + tolerance < head:
            raise ValueError("The archived first window does not reproduce Head within tolerance.")
        changes.append(maximum - head)
        if row["recorded_label"] not in (0, 1):
            raise ValueError("Non-binary development label.")
        y = row["recorded_label"]
        long = row["context"]["head"]["omitted_head_tokens"] > 0
        h, m = head >= cutoff, maximum >= cutoff
        ties += (head == cutoff) + (maximum == cutoff)
        legacy_delta += (bool(row["default_decisions"]["head"]) != h) + (bool(row["default_decisions"]["sliding_max"]) != m)
        head_cells[2 * y + h] += 1
        for key in ("all", "long" if long else "short"):
            bucket = buckets[key]
            bucket["rows"] += 1
            bucket["positives"] += y
            bucket["head_negative"] += not h
            bucket["head_negative_long"] += long and not h
            bucket["higher_max_score"] += maximum - head > tolerance
            bucket["head_to_max_positive"] += not h and m
            bucket["head_to_max_negative"] += h and not m
    head_negative_long_by_label = {str(label): sum(
        row["recorded_label"] == label and row["scores"]["head"] < cutoff
        and row["context"]["head"]["omitted_head_tokens"] > 0 for row in trace["records"]) for label in (0, 1)}
    return {"cohorts": buckets, "head_confusion_tn_fp_fn_tp": head_cells,
            "long_head_negative_by_label": head_negative_long_by_label,
            "max_abs_first_window_drift": max(drift), "max_score_increase": max(changes),
            "exact_cutoff_scores": ties, "decisions_changed_from_archived_rule": legacy_delta}


def _mcc(tn, fp, fn, tp):
    tn, fp, fn, tp = np.broadcast_arrays(tn, fp, fn, tp)
    tn, fp, fn, tp = (cell.astype(float) for cell in (tn, fp, fn, tp))
    denom = np.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return np.divide(tp * tn - fp * fn, denom, out=np.full(denom.shape, np.nan), where=denom != 0)


def mcc_delta(cells):
    """Six nested decision cells: for each true label, both-negative, flip, both-positive."""
    n00, n01, n11, p00, p01, p11 = np.moveaxis(np.asarray(cells), -1, 0)
    return _mcc(n00, n01 + n11, p00, p01 + p11) - _mcc(n00 + n01, n11, p00 + p01, p11)


def joint_probabilities(head, scenario):
    prevalence, recall, fpr = scenario["prevalence"], head["head_recall"], head["head_false_positive_rate"]
    gain, extra_fp = scenario["extra_positive_recall"], scenario["extra_false_positive_rate"]
    rho = scenario["within_family_correlation"]
    if not (0 < prevalence < 1 and 0 < rho < 1 and 0 < recall < 1 and 0 < fpr < 1
            and 0 <= gain <= 1 - recall and 0 <= extra_fp <= 1 - fpr):
        raise ValueError("Scenario violates the nested Head/Max probability model.")
    return np.r_[(1 - prevalence) * np.array([1 - fpr - extra_fp, extra_fp, fpr]),
                 prevalence * np.array([1 - recall - gain, gain, recall])]


def _wilson(hits, n):
    z = 1.959963984540054
    rate = hits / n
    denominator = 1 + z*z/n
    center = (rate + z*z/(2*n))/denominator
    radius = z * sqrt(rate*(1-rate)/n + z*z/(4*n*n))/denominator
    return [max(0., center-radius), min(1., center+radius)]


def simulate(design, protocol):
    rng = np.random.default_rng(design["simulation_seed"])
    sizes = design["possible_rows_per_family"]
    families = design["candidate_project_families"]
    draws = design["bootstrap_draws_per_study"]
    replicates = design["study_replicates"]
    minimum = design["proposed_minimum_mcc_gain"]
    target = design["target_detection_probability"]
    if (not families or families != sorted(set(families)) or not sizes or
            any(type(n) is not int or n < protocol["min_project_families"] for n in families) or
            any(type(n) is not int or n < 1 for n in sizes) or type(draws) is not int or draws < 2 or
            type(replicates) is not int or replicates < 2 or not (0 < minimum < 1 and 0 < target < 1)):
        raise ValueError("Invalid study sizes or planning targets.")
    result = {}
    for scenario in design["scenarios"]:
        probs = joint_probabilities(design["scenario_rates"], scenario)
        nonzero = probs > 0
        concentration = 1 / scenario["within_family_correlation"] - 1
        if scenario["name"] in result:
            raise ValueError("Duplicate scenario name.")
        results = []
        smallest = None
        for n in families:
            adequate = scoreable = positive = practical = 0
            widths = []
            for _ in range(replicates):
                counts = np.zeros((n, 6), dtype=int)
                counts[:, nonzero] = rng.multinomial(rng.choice(sizes, n), rng.dirichlet(probs[nonzero]*concentration, n))
                class_support = min(np.count_nonzero(counts[:, :3].sum(axis=1)), np.count_nonzero(counts[:, 3:].sum(axis=1)))
                if class_support < protocol["min_families_per_class"]:
                    continue
                adequate += 1
                sample = rng.integers(n, size=(draws, n))
                delta = mcc_delta(counts[sample].sum(axis=1))
                finite = delta[np.isfinite(delta)]
                if len(finite) < protocol["minimum_valid_draw_fraction"] * draws:
                    continue
                scoreable += 1
                lo, hi = np.quantile(finite, (.025, .975))
                widths.append(hi - lo)
                positive += bool(lo > 0)
                practical += bool(lo > minimum)
            ci = _wilson(practical, replicates)
            if ci[0] >= target and smallest is None:
                smallest = n
            results.append({"families": n, "class_gate_passed": adequate, "intervals_produced": scoreable,
                            "probability_ci_lower_above_zero": positive / replicates,
                            "probability_ci_lower_above_proposed_gain": practical / replicates,
                            "monte_carlo_wilson_95_for_practical_probability": ci,
                            "median_study_ci_width": float(np.median(widths)) if widths else None})
        result[scenario["name"]] = {"assumed_population_mcc_difference": float(mcc_delta(probs)),
                                    "smallest_simulated_family_count_meeting_target": smallest, "results": results}
    return result


def build(root):
    plan_path = root / "config/codebert_v22_independent_comparison.json"
    design_path = root / "config/codebert_v22_sampling_design.json"
    study = root / "reports/codebert_v22"
    plan, plan_sha = _read(plan_path)
    design, design_sha = _read(design_path)
    manifest, manifest_sha = _read(study / "independent_validation/reproducibility_manifest.json")
    trace, trace_sha = _read(study / "context_trace.json")
    if (manifest["artifact_sha256"]["config/codebert_v22_independent_comparison.json"] != plan_sha
            or manifest["artifact_sha256"]["reports/codebert_v22/context_trace.json"] != trace_sha
            or plan["checkpoint_sha256"] != trace["binding"]["checkpoint_sha256"]
            or manifest["checkpoint_sha256"] != plan["checkpoint_sha256"]
            or manifest["cohorts"]["selection"]["sha256"] != trace["selection_digest"]
            or len(trace["records"]) != manifest["cohorts"]["selection"]["rows"]):
        raise ValueError("Planning inputs differ from the frozen development evidence.")
    return {"status": "DESIGN_ONLY_NO_INDEPENDENT_DATA", "checkpoint_sha256": plan["checkpoint_sha256"],
            "dataset_version": manifest["dataset_version"], "selection_digest": trace["selection_digest"],
            "hashes": {"frozen_protocol": plan_sha, "planning_config": design_sha, "frozen_manifest": manifest_sha,
                       "development_trace": trace_sha, "source": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()},
            "environment": {"python": platform.python_version(), "numpy": np.__version__},
            "planning_config": design,
            "archived_development_only": trace_diagnostics(trace, plan["common_threshold"], design["first_window_score_tolerance"]),
            "hypothetical_power_sensitivity": simulate(design, plan),
            "independent_test_records_read": 0, "training_performed": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    data = json.dumps(build(ROOT), indent=2, allow_nan=False)
    with args.output.open("x", encoding="utf-8", newline="\n") as file:
        file.write(data + "\n")


if __name__ == "__main__":
    main()
