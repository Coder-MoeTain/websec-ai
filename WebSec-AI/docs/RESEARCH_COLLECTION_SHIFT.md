# Collection-shift study

## Question and design

The [in-domain shortcut ablation](RESEARCH_FOLLOWUP.md) measured how removing
names, comments, and literal contents changed performance within the existing
test distribution. This follow-up asks whether that syntax-only representation
loses less performance when a collection is removed from training.

- Use the same hash-verified train and test splits. No model or vocabulary
  was fit on validation or test; their provenance can be used to identify
  projects to withhold. Exclude synthetic records and parser failures from
  all arms. The test cohorts contain 391 records in total.
- Treat the Java and Python OWASP Benchmark collections as one family. In
  each fold, withhold training leakage groups that contain that family or
  a recorded project ID linked to it. This screens known links, not
  undocumented aliases, clones, or forks.
- Compare raw and syntax TF-IDF on exactly the same test rows. Compare
  withheld training to an ordinary seeded control drawn from the eligible
  training pool. Match the multiset of language/label combinations within
  each intact eligible leakage group, keeping the same group counts and
  training size. This prevents these measured composition differences
  from explaining the comparison.
- The initial control admitted very little target material. Keep those
  results unchanged and add a **sensitivity analysis** maximizing the
  number of direct target-family rows under the same matching constraints.
  Selection uses training metadata, never test scores. Even this control
  does not measure learning exposure in other collections or pretraining.
- Estimate relative retention as the change from matched to withheld for
  syntax, minus that change for raw text. Positive values mean syntax lost
  less relative to its own control. This is different from having higher
  absolute withheld performance. Use 2,000 paired test-group resamples;
  intervals condition on the fixed training samples and are exploratory.
  No pooled cross-collection estimate is reported.

## Actual findings

- **OWASP Benchmark family:** 296 test records in 294 groups. With the
  family withheld, macro-F1 was **0.336 raw** and **0.482 syntax**. The
  ordinary and maximum-exposure controls each contained only **6** direct
  target-family examples among 326 training records. The matched and
  withheld macro-F1 scores were identical for each model, and the retention
  contrast was zero across the observed resamples. That zero-width
  conditional interval is not evidence that exposure to OWASP Benchmark
  has no effect.
- **NIST SARD:** 81 test records in 73 groups. Withheld scores were
  **0.316 raw** and **0.428 syntax**. The ordinary control included **1**
  target record, and the maximum-exposure control admitted **6** of
  1,532 training records. Relative retention against the latter was
  **−0.027** (95% interval **[−0.144, +0.089]**), inconclusive.
- **BADASS:** 14 test records in 7 groups. Withheld scores were
  **0.563 raw** and **0.476 syntax**. Neither matched control could
  include any target record, so there is no exposure contrast. This fold
  is too small for an uncertainty interval under the study's group cutoff.

**Interpretation:** Syntax-only scores were higher under withholding in two
collections, but the matched design could admit at most six target records
per fold, and none in one fold. This limited overlap prevents a convincing
test of whether syntax masking retains more performance as exposure changes.
The benchmark collections also couple language, vulnerability categories, and
labeling conventions. Results do not establish a general advantage or an
independent, future-project outcome. The next study needs projects with
overlapping language and class support and enough project families to
compare, without weakening the blinded holdout criteria.

## Verification

Windows and network-disabled Linux ran the complete experiment and
produced identical fold data, exclusion counts, and result digest:
`b222c9e81c5a356cbd6d1044230630bb17a916681453ec73f64f978ee2d14064`.
Linux used Docker image
`sha256:45815326348786eb19e16d76bf4380d616a05f9836fbb2a02f507e17393d07e8`.
The original runner reproduced the earlier shortcut study unchanged.
**50 focused research regression tests passed in 3.31 s.** No model
checkpoint or calibrated threshold was changed.

```powershell
python -m src.evaluation.source_shift --output reports/research/collection_shift_windows_replay.json
.\scripts\replicate_research.ps1 -Study source_shift -Output reports/research/collection_shift_linux_replay.json
python -m pytest -o addopts= -q tests/test_source_shift.py tests/test_research_followup.py tests/test_baseline_study.py tests/test_research_integrity_v7.py tests/test_research_quality.py
```

Final evidence: [Windows study](../reports/research/collection_shift_v2_windows.json)
and [Linux replication](../reports/research/collection_shift_v2_linux.json).
The [initial run](../reports/research/collection_shift_windows.json) preserves
the ordinary-control analysis before adding maximum-exposure sensitivity.
The [independent holdout gate](../reports/research/holdout_gate.json) remains
blocked; none of these runs counts as an independent external validation.
