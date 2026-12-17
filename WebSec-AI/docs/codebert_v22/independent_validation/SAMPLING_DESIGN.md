# V2.2 research supplement: context evidence and holdout sampling

**Research only.** This supplement uses the archived development selection
trace for dataset `1.0.0` and seed-42 checkpoint SHA-256
`5c0b6b86fb66c801926e613a6ee137ee11ec6d6fa54ea6b43c90498caa4f0f22`.
No model was retrained, no threshold was calibrated, and no independent
records were read. The [frozen protocol](../../../config/codebert_v22_independent_comparison.json)
and [Paper 1 draft](PAPER_1_DRAFT.md) remain unchanged.

## What the archive establishes

Using the frozen comparison threshold `score >= 0.5`, the first sliding
window exactly reproduced the Head score on all 215 archived selection
records. The seed-42 Head omitted tokens on 38 records. Sliding Max raised
seven scores, all among those 38, by up to 0.04785, but changed no decisions
(and neither policy had a score exactly at the cutoff).

At this shared threshold, only long records already classified negative by
Head had scope to become positive. There were six: two recorded vulnerable
examples and four recorded negative examples. Taking the maximum over
windows that include the identical Head window cannot lower a score, so it
can increase recall or false-positive rate (or both), but cannot decrease
either at the same cutoff. This does not hold as a comparison of policies
at separately calibrated cutoffs. The result shows a decision tie for this
checkpoint and development cohort, not that sliding context improves or
fails to improve performance on unseen projects.

## Prospective sensitivity analysis

The [configuration](../../../config/codebert_v22_sampling_design.json) defines
six hypothetical scenarios. Each simulated study contains 30, 60, 120 or
240 independent project families, with 4, 8, 12 or 16 verified records per
family drawn with equal probability. A Dirichlet–multinomial model generates
paired Head/Max decisions with positive within-family correlation. Head recall
of 0.667 and false-positive rate of 0.117 are rounded development anchors;
future prevalence, clustering and decision-flip rates are assumptions, not
estimates. Each scenario and family count uses 400 studies, each with a
500-draw paired family bootstrap. The actual scoring protocol uses 2,000
draws; the simulation is an approximation, not a change to the scorer.

The [machine-readable results](../../../reports/codebert_v22/independent_validation/sampling_design.json)
give the frequency with which a 95% paired interval's lower bound exceeds
zero and, separately, exceeds a proposed practical margin of `+0.05` MCC.
Studies that do not yield an eligible interval stay in the denominator.
For planning only, a family count meets target when the lower bound of
the Monte Carlo Wilson interval for clearing the practical margin is at
least 80%. The Wilson intervals describe simulation uncertainty, not a
confidence interval for the model's real performance.

- Under the larger-gain, weaker-clustering scenario (assumed ΔMCC `+0.1055`),
  120 families cleared the margin in 79.5% of simulations (Monte Carlo
  95% interval: 75.3–83.2%); 240 cleared it in 95.5% (93.0–97.1%).
  Only 240 met the planning target.
- With the same assumed effect but stronger clustering, 240 families
  cleared the margin in 79.5% (75.3–83.2%) and did not meet the target.
  At 10% prevalence with stronger clustering, 240 cleared it in 24.5%
  (20.5–28.9%), although 95.25% of intervals excluded zero in the
  positive direction. Statistical detection is not practical improvement.
- With a smaller assumed gain (`+0.0176`), 52.75% of intervals cleared zero at
  240 families, and none cleared `+0.05` at that size. The identical-decision
  and false-alarm tradeoff scenarios also failed to meet the planning target.

The frozen 30-family minimum is an eligibility gate, not a power guarantee.
The simulation does not establish a universal recruitment target, model
between-language variation, or guarantee useful precision for any language
slice. Before recruitment, a custodian can use verified, non-test metadata
to assess feasible family-size, clustering and language quotas. If a
practical-effect margin is to become confirmatory, register it prospectively
as a separate amendment or follow-up, before access to test labels. Do not
adjust the target after inspecting holdout results.

## Reproduce

From the repository root with the project environment active, write to a
new path (the command refuses to overwrite an existing report):

```shell
python -m src.evaluation.codebert_v22_sampling_design --output sampling-design-replay.json
python -m pytest -o addopts= -q -p no:cacheprovider tests/test_codebert_v22_sampling_design.py tests/test_codebert_v22_independent.py tests/test_codebert_v22.py
```

The runner verifies the frozen protocol and trace against the existing
manifest. The output records their hashes, selection identity, planning
config and code hashes, and Python and NumPy versions. A network-disabled
Linux container (Python 3.11.13) reproduced all result and binding fields
from native Windows (Python 3.12.10), excluding the environment field.
Both used NumPy 2.1.3, and all 27 focused tests passed on each platform.
This verifies computational reproducibility, not independent generalization.

The next step remains the [custodian handoff](INDEPENDENT_EVALUATION.md#custodian-handoff):
a complete prior-use inventory and two disjoint reviewed external cohorts
for calibration and blinded testing. These simulations do not satisfy that
requirement.
