"""Primary transfer statistic for an already adjudicated, aligned research cohort."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import json

import numpy as np

from src.evaluation.baseline_study import _macro_f1
from src.evaluation.holdout_gate import PROTOCOL


@dataclass(frozen=True)
class Cohort:
    labels: list[int]
    raw: list[int]
    syntax: list[int]
    project_families: list[str]


def _counts(cohort: Cohort) -> tuple[set[str], np.ndarray]:
    tracks = (cohort.labels, cohort.raw, cohort.syntax)
    if (not all(len(track) == len(cohort.project_families) for track in tracks)
            or any(type(x) is not int or x not in (0, 1) for track in tracks for x in track)
            or any(not isinstance(group, str) or not group.strip() for group in cohort.project_families)):
        raise ValueError("Both models require identical binary-labeled rows and project families.")
    groups, indexes = np.unique(cohort.project_families, return_inverse=True)
    counts = np.zeros((len(groups), 2, 4), dtype=np.int64)
    truth = 2 * np.asarray(cohort.labels, dtype=np.int64)
    for model, decision in enumerate(tracks[1:]):
        np.add.at(counts[:, model, :], (indexes, truth + np.asarray(decision, dtype=np.int64)), 1)
    return set(groups.tolist()), counts


def _difference(counts: np.ndarray) -> np.ndarray:
    f1 = _macro_f1(counts)
    return f1[..., 1] - f1[..., 0]


def estimate(in_domain: Cohort, independent: Cohort, *, protocol: Path = PROTOCOL) -> dict:
    """Estimate the registered difference-in-differences, conditional on fixed models.

    The caller must enforce a blinded manifest review and align saved predictions and
    labels before invoking this pure statistic. It does not unblind or fit models.
    """
    frozen = protocol.read_bytes()
    policy = json.loads(frozen)
    if policy["protocol_id"] != "websec-independent-holdout-v1":
        raise ValueError("Cannot apply this statistic to a different protocol.")
    a_groups, a = _counts(in_domain)
    b_groups, b = _counts(independent)
    if a_groups & b_groups:
        raise ValueError("The two cohorts have overlapping project families.")
    minimum = policy["minimum_families_per_class_after_unblinding"]
    b_minimum = policy["candidate_min_project_families"]
    bounds = {
        "protocol_sha256": hashlib.sha256(frozen).hexdigest(),
        "in_domain_families": len(a_groups),
        "independent_families": len(b_groups),
    }

    def support(counts: np.ndarray) -> bool:
        # Truth class support does not depend on either model's decisions.
        return all(np.count_nonzero(counts[:, 0, start:start + 2].sum(axis=1)) >= minimum for start in (0, 2))

    if len(b_groups) < b_minimum or not support(a) or not support(b):
        return {**bounds, "status": "INSUFFICIENT_SUPPORT", "reason": "Too few project families or class-bearing families."}
    fixed = policy["bootstrap"]
    resamples, threshold = fixed["replicates"], policy["practical_effect_macro_f1"]
    rng_a, rng_b = [np.random.default_rng(s) for s in np.random.SeedSequence(fixed["seed"]).spawn(2)]
    values = []
    batch = max(1, min(64, 65536 // max(len(a), len(b))))
    for start in range(0, resamples, batch):
        size = min(batch, resamples - start)
        a_draw = a[rng_a.integers(len(a), size=(size, len(a)))].sum(axis=1)
        b_draw = b[rng_b.integers(len(b), size=(size, len(b)))].sum(axis=1)
        values.extend(_difference(b_draw) - _difference(a_draw))
    valid = np.array(values)
    valid = valid[np.isfinite(valid)]
    difference_a = float(_difference(a.sum(axis=0)))
    difference_b = float(_difference(b.sum(axis=0)))
    bounds.update({
        "in_domain_syntax_minus_raw": difference_a,
        "independent_syntax_minus_raw": difference_b,
        "effect_macro_f1": difference_b - difference_a,
        "practical_effect_macro_f1": threshold,
        "valid_resamples": len(valid),
        "requested_resamples": resamples,
    })
    if len(valid) < fixed["minimum_valid_replicates"]:
        return {**bounds, "status": "INSUFFICIENT_SUPPORT", "reason": "Too few resamples contain both classes."}
    lower, upper = np.quantile(valid, [0.025, 0.975]).tolist()
    if lower > threshold:
        verdict = "SUPPORTS_PRACTICAL_EFFECT"
    elif upper < threshold:
        verdict = "DOES_NOT_SUPPORT_PRACTICAL_EFFECT"
    else:
        verdict = "INCONCLUSIVE"
    return {**bounds, "status": verdict, "lower_95": lower, "upper_95": upper}
