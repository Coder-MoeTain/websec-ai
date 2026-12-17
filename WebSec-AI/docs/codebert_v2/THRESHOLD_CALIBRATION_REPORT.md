# CodeBERT V2 threshold calibration

The original training metrics use `argmax` over two logits, with class 1
vulnerable and class 0 winning exact ties. The research calibration uses
softmax index 1 and `score >= threshold`. The older `0.45` decision point
belongs to different weights and was not read by this calibration pipeline.

The sweep includes the observed score cutoffs and `0`, `0.5`, and `1`.
It reports confusion matrices, precision, recall, specificity, F1, macro-F1,
F2, MCC, FPR, and FNR. The **balanced** point maximizes macro-F1, then MCC;
**high precision** maximizes precision, then recall; **recall-weighted**
maximizes F2, then recall. These are development operating points, not
acceptance targets. Optional minimum precision and recall are
configurable; when no positive-prediction operating point meets them, no
threshold is registered.

## Archived epoch 7: validation reuse

**VERIFIED, descriptive only.** The 443 rows were used for original epoch
selection, so threshold fitting on them has selection bias.

| Point | Threshold | Precision | Recall | Specificity | Macro-F1 | FPR | FNR | TN / FP / FN / TP |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| Balanced | .4984 | .882 | .381 | .952 | .642 | .048 | .619 | 217 / 11 / 133 / 82 |
| High precision | .9993 | 1.000 | .116 | 1.000 | .457 | .000 | .884 | 228 / 0 / 190 / 25 |
| Recall-weighted | .3213 | .557 | .981 | .263 | .561 | .737 | .019 | 60 / 168 / 4 / 211 |

Displayed thresholds are rounded; use the full-precision values in the
artifact. Raw Brier was `.1950` and 10-bin ECE `.0408`. Temperature scaling
on the same rows gave `T=2.1089`, Brier `.1928`, ECE `.0360`. The small
in-sample improvements do not verify transport to another dataset and
the fit was not applied to any decision threshold.

[Sweep and reliability bins](../../reports/codebert_v2/calibration/epoch7_validation_reuse.json) ·
[PR, ROC, threshold and reliability plots](../../reports/codebert_v2/calibration/epoch7_validation_reuse.svg)

## V2 source-512: separate 97-row calibration cohort

**VERIFIED, development-only.** The 336 selection rows chose the
checkpoint and the 512-token head policy: macro-F1 `.5852` versus
`.5628` for sliding mean. The 97 calibration rows (41 positive)
were not used to fit weights or select the checkpoint and policy.
One recorded project nevertheless overlaps fitting; the cohort is
small and its source mixture differs from selection.

| Point | Threshold | Precision | Recall | Specificity | Macro-F1 | FPR | FNR | TN / FP / FN / TP |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| Balanced | .299009 | .707 | .707 | .786 | .747 | .214 | .293 | 44 / 12 / 12 / 29 |
| High precision | .996813 | 1.000 | .268 | 1.000 | .606 | .000 | .732 | 56 / 0 / 30 / 11 |
| Recall-weighted | .102999 | .513 | 1.000 | .304 | .572 | .696 | .000 | 17 / 39 / 0 / 41 |

Compared with this checkpoint's own uncalibrated `argmax` on the same
97 rows, the balanced point recovered four more positives at the cost
of two additional false positives. Accuracy is `.7526`, positive-class
F1 `.7073`, MCC `.4930`, ROC-AUC `.8031`, AP `.7789` and trapezoidal
PR-AUC `.7759`. Do not compare these numbers directly to epoch 7 on the
full 443-row validation set. The high-precision point predicted only
11 positives; it does not establish a zero population false-positive rate.

Raw Brier was `.1922`, ECE-10 `.1611`. The in-sample diagnostic
temperature fit (`T=1.9982`) yielded `.1765` Brier and `.0591` ECE-10.
It is **not applied** to the registered scores. The project-group
bootstrap, conditional on the selected threshold, gave precision
95% interval `[.553, .853]` and recall `[.485, 1.000]` across
2,000 replicates of 34 groups. These intervals do not account for
threshold search or estimate unseen-project performance.

[Exact checkpoint-bound threshold, sweep and confusion matrices](../../reports/codebert_v2/calibration/9ea59b52a48c3ab8-536a99827cf0.json) ·
[PR, ROC, threshold and reliability plots](../../reports/codebert_v2/calibration/9ea59b52a48c3ab8-536a99827cf0.svg)
