# V2.2 calibration report

**External calibration: blocked.** No new threshold was selected.
The only eligible checkpoint is CodeBERT-base V2.2, seed 42,
SHA-256 `5c0b6b86fb66c801926e613a6ee137ee11ec6d6fa54ea6b43c90498caa4f0f22`.
The existing threshold belongs to dataset `1.0.0` and development
calibration cohort `5ca984c79e9911e00d95658d2a00b1b75f09386325f84e4c23618cef0a3058da`.
It is not an external threshold, and cannot be carried forward as one.

The [development replay](../../../reports/codebert_v22/calibration_replay.json)
reproduced `0.3524026423692703` and the confusion counts exactly on
280 records (166 positives, 114 negatives). At this cutoff: precision
72.90%, recall 93.98%, specificity 49.12%, F1 82.11%, macro-F1 72.16%,
MCC .4989, Brier .1907, ECE-10 .1061, TN 56 / FP 58 / FN 10 / TP 156.
At `.5`: precision 86.96%, recall 60.24%, specificity 86.84%. The lower
cutoff recovered 56 positives but added 43 false positives. Brier and
ECE summarize raw scores and do not change merely because the threshold
moves. The [archived sweep](../../../reports/codebert_v22/calibration.json)
also includes precision-oriented, F2, and macro-F1 operating points.

When fresh external data is available, `calibrate` will use only
verified calibration labels. It reports the threshold sweep, confusion
and operating-point metrics, ROC/PR areas, raw Brier and ECE-10.
The preregistered choice maximizes positive-class F1, then MCC, then
observed cutoff, and uses the midpoint with the next lower score.
The receipt binds checkpoint, model version, manifest and data version,
calibration method and timestamp. The custodian freezes that receipt
before the test source is scored; no new threshold is written to the
existing registry or any serving configuration.
