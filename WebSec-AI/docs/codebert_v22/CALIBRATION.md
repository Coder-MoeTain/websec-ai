# CodeBERT V2.2 calibration

The [calibration artifact](../../reports/codebert_v22/calibration.json)
and [registry](../../reports/codebert_v22/model_registry.json) bind
the exact checkpoint SHA-256, dataset `1.0.0`, calibration cohort digest,
inference context and source hashes, timestamp and method.

The 280 calibration rows were not used to fit weights, rank policies,
or choose an epoch or training seed. The evaluator sweeps the positive
softmax-based source score, compares `.5`, precision-oriented, F2
recall-oriented, best macro-F1 and best vulnerable-class F1 operating
points. The preregistered checkpoint threshold maximizes F1, breaks ties
by MCC and higher observed cutoff, then uses the midpoint of the
equivalent decision interval. No numeric product acceptance limit or
historic checkpoint threshold is reused.

Temperature scaling is diagnostic only. Its fit partition and threshold
diagnostic partition are separated by project and clone relationships.
Raw and transformed Brier, ECE, ranking metrics and operating points
are compared on the same diagnostic rows. It is not applied in the
served research score and is not claimed to transfer to unseen data.

## Measured operating points

The seed-42 checkpoint `5c0b6b86fb66c801926e613a6ee137ee11ec6d6fa54ea6b43c90498caa4f0f22`
uses 512-token overlapping max. The calibration cohort has 166 recorded
positives and 114 recorded negatives.

| Operating point | Threshold | Precision | Recall | Specificity | F1 | Macro-F1 | MCC | TN / FP / FN / TP |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| Default | .500000 | .870 | .602 | .868 | .712 | .711 | .470 | 99 / 15 / 66 / 100 |
| Precision-oriented | .760924 | 1.000 | .247 | 1.000 | .396 | .521 | .343 | 114 / 0 / 125 / 41 |
| Recall-weighted F2 | .321041 | .689 | .988 | .351 | .812 | .662 | .466 | 40 / 74 / 2 / 164 |
| Balanced macro-F1 | .370002 | .749 | .898 | .561 | .816 | .736 | .497 | 64 / 50 / 17 / 149 |
| Registered F1 | .352403 | .729 | .940 | .491 | .821 | .722 | .499 | 56 / 58 / 10 / 156 |

Use the full registered threshold `0.3524026423692703`, not its rounded
display. It recovered 56 positives relative to default at the cost of 43
additional false positives: **50.88% false-positive rate** and 6.02%
false-negative rate. Accuracy was 75.71%, balanced accuracy 71.55%,
ROC-AUC `.8304`, average precision `.8770`, trapezoidal PR-AUC `.8765`,
Brier `.1907`, and ECE-10 `.1061`. The zero observed false positives at
the precision point do not imply a zero population false-positive rate.
The balanced alternative is worth carrying forward, but the frozen
research registry was not retuned after looking at these results.

Fitting temperature on 184 grouped calibration rows gave `T=.7254`.
On the other 96 rows, Brier decreased from `.1699` to `.1685`, ECE-10
increased from `.1697` to `.2212`, and the separately swept F1 point
kept identical decisions. There is no consistent calibration gain.

[Exact calibration replay](../../reports/codebert_v22/calibration_replay.json)
reloaded the model in a new container and reproduced the threshold and
confusion counts exactly.
