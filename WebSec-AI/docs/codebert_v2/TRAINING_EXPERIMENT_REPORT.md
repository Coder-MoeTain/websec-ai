# CodeBERT V2 training experiments

## Reproduction on the original 443 validation records — VERIFIED

`codebert-v2-20261211-reproduce-256` replicated the original seven-epoch
macro-F1 trajectory: `.559324`, `.604283`, `.604937`, `.595274`,
`.598206`, `.618207`, `.620110`. It completed 1,736 optimizer steps
in 179.59 s on an RTX 5080, with 2,834,565,120 peak allocated CUDA
bytes. The run writes its own checkpoint and does not attest bitwise
weight equality with December 11.

At original validation epoch 4, the fixed `argmax` policy produced
57.0% precision and 91.2% recall with 148 false positives. At epoch 7,
the same policy produced 87.2% precision and 34.9% recall with 11 false
positives. The scores come from different checkpoints, not from adjusting
one model's threshold. Neither result decides production suitability.

## Controlled comparison protocol

The source-only matrix uses 1,978 training records and the same 336
selection records for every arm. Its 97 calibration records do not enter
fitting or model selection. As described in the dataset audit, the
development cohorts do not constitute a clean external holdout. The
model-selection numbers are not directly comparable to the reproduction's
443-row results. All arms start from the same pretrained CodeBERT.

Each checkpoint is selected by validation macro-F1 rather than accuracy,
with early stopping after two non-improving epochs. The five matrix
arms have a three-epoch budget. Cross-arm ties are broken by recall,
precision, then arm ID. AP, ROC-AUC, Brier and ECE describe each
selected checkpoint but do not alter this ranking. The winning arm's
head and sliding-mean policies are compared on selection data before
its threshold is fit. This fixed ordering is for research, not a
production-release criterion.

Unweighted two-logit cross-entropy implements ordinary binary logistic
loss, since `softmax(z)[1] = sigmoid(z[1] - z[0])`. The other objective
arms separately use inverse-frequency loss, focal loss (gamma 2), or
inverse-frequency sampling with unweighted loss. No calibration or test
row is oversampled. The training positive rate is 54.0%; class weighting
does not imply severe imbalance.

[Configurations, histories, resource measurements, and digests](../../reports/codebert_v2/experiments/)

## Completed matrix and matched-cohort comparison — VERIFIED

The following are head-policy results at the fixed 0.5 operating point
on the same 336 selection rows. Every trained arm selected epoch 3.

| Arm | Macro-F1 | Precision | Recall | Specificity | MCC | AP | Brier | ECE-10 | Train seconds |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Inverse-frequency 256 | .540 | .545 | .718 | .386 | .109 | .673 | .210 | .068 | 76.21 |
| Inverse-frequency 512 | .585 | .800 | .329 | .916 | .302 | .718 | .207 | .031 | 142.41 |
| Unweighted 256 | .503 | .546 | .941 | .199 | .209 | .658 | .222 | .071 | 78.38 |
| Focal 256 | .508 | .549 | .953 | .199 | .232 | .667 | .220 | .047 | 75.35 |
| Weighted sampling 256 | .582 | .909 | .294 | .970 | .357 | .671 | .213 | .054 | 75.87 |

512 reduced combined train/selection truncation from 2,043 to 1,748 and
selection-only truncation from 298 to 258. Peak allocated CUDA memory
rose from 2,834,565,120 to 4,180,985,856 bytes. Its higher macro-F1
comes with a substantial drop in fixed-threshold recall relative to the
256-token reference. Neither focal nor unweighted loss gave acceptable
specificity by inspection of their trade-offs; no product floor was set.
Weighted sampling almost matched macro-F1 and exceeded MCC, but its recall
was lower. All comparisons are single-seed, not estimates of variance.

**The new checkpoint did not beat the strongest archived operating policy
on this cohort.** On the same 336 repeatedly used records, historical
epoch-7 head scored `.579` macro-F1 and `.698` AP; historical epoch-7
non-overlapping sliding mean scored `.684` macro-F1, `.787` AP, `.708`
precision and `.641` recall. The latter is a useful benchmark for a future
blinded study, not a promotion recommendation. Its weights had already
been selected using the full 443 validation records. The new checkpoint
uses the native 512 head because it beat that checkpoint's overlapping
sliding mean on selection (`.585` vs `.563` macro-F1).

[Matched selection metrics including trapezoidal PR-AUC and ROC-AUC](../../reports/codebert_v2/evaluation/matrix_selection-20261211.json)

## One-factor hyperparameter screen — VERIFIED

These six additional fresh CUDA runs kept the 256-token inverse-frequency
source-only recipe and the same selection cohort. Each changed one knob
relative to a one-epoch reference. They were not eligible for candidate
ranking and did not access calibration rows or test data.

| Arm / change | Optimizer steps | Macro-F1 | Precision | Recall | Specificity | MCC |
|---|---:|---:|---:|---:|---:|---:|
| One-epoch reference | 248 | .485 | .536 | .918 | .187 | .153 |
| Learning rate `1.5e-5` | 248 | .499 | .510 | .618 | .392 | .009 |
| Batch size `4` | 495 | .496 | .544 | .947 | .187 | .207 |
| Weight decay `0.02` | 248 | .495 | .538 | .906 | .205 | .156 |
| Warmup ratio `0.12` | 248 | .495 | .540 | .918 | .199 | .168 |
| Accumulation `2` | 124 | .463 | .857 | .141 | .976 | .212 |

Batch size and accumulation alter the update budget and effective batch.
The one-epoch reference's `.485` and three-epoch reference's `.540`
also differ in scheduler horizon. These results are screening evidence,
not isolated estimates of which settings would improve a longer,
multi-seed study. No screen setting was promoted to the winning
configuration.
