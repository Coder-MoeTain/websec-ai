# V2.2 paired development ablation and errors

Source: [verified development trace summary](../../../reports/codebert_v22/independent_validation/development_evidence.json),
seed 42 from [Model Integrity](MODEL_INTEGRITY.md), dataset `1.0.0`,
215 policy-selection records. The archived decision is `score > .5`;
the prospective protocol defines `score >= .5`. This is a retrospective
analysis of already-used selection rows, not independent evidence.

- **Long input:** 512 Head omitted content from 38 inputs; Sliding Max
  covered it. Both made the same decisions on all 215 and each had seven
  false positives and two misses among the 38 truncated inputs.
  Selection across seeds broke their classification tie on average
  precision, `.9363` for Max versus `.9360` for Head.
- **Pooling on identical windows:** Max had 9 false positives and 46
  misses. Mean had 6 false positives and 51 misses. In the 38 long
  inputs, the counts were 7/2 and 4/7 for Max and Mean respectively.
  Thus, pooling affects the precision–recall trade-off on these rows.
- **Function segmentation:** Named functions were recovered on 106
  inputs (64 positive, 42 negative). Function aggregation disagreed
  with Max on 26 of these; both produced five false positives, and
  Functions missed 10 versus Max's 20. The remaining 109 fell back to
  sliding; both had 4 false positives and 26 misses. Parser recovery,
  grouping, and pooling all differ on the parsed subset; this does not
  isolate a causal function-boundary effect.
- **Hybrid:** On the parsed subset it had 2 false positives and 25
  misses; the same counts as Sliding Mean. Head truncation, segmentation,
  and evidence weighting should not be inferred to help from this
  comparison. A matched combination/weighting intervention would be
  required to isolate hybrid evidence.
- **Language:** Max's false positives / misses on selection were Java
  4 / 4 (32 rows), PHP 4 / 30 (143), Python 1 / 6 (22), JavaScript
  0 / 6 (18). These are not transferable language performance estimates.

At the separate **development calibration** threshold, 35 of 58 false
positives and all 10 misses were within `.1` of the threshold. Synthetic
records had 25 false positives among 39 recorded negatives and no
misses among 39 positives. The remaining records had 33 of 75 false
positives and 10 of 127 misses; they are not all independently verified.
See the [bound development error ledger](../../../reports/codebert_v22/error_analysis.json).

Prioritize reviewed hard negatives, repository-diverse JavaScript and
PHP, and paired long examples with adjudicated defect and surrounding
region annotations. Binary labels alone cannot distinguish parsing,
localization, and cross-function semantic failures. No labels were
changed based on predictions.
