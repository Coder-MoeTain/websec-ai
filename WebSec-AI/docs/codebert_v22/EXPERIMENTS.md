# CodeBERT V2.2 controlled experiments

Dataset version `1.0.0`, [grouped development
partition](DATASET_AUDIT.md). The [model registry](../../reports/codebert_v22/model_registry.json)
and [comparison JSON](../../reports/codebert_v22/selection_comparison.json)
bind the exact winning checkpoint and every comparison checkpoint.

The [registered plan](../../config/codebert_v22.json) compares one 256-token
and one 512-token recipe on the identical fitting and selection cohorts
with seeds `42`, `43`, and `44`. Each run starts from pretrained
`microsoft/codebert-base` and uses three epochs, inverse-frequency
cross-entropy, batch size 8, gradient accumulation 1, AdamW, learning rate
`2e-5`, weight decay `.01`, 6% linear warmup, and no annotated-region
cropping. The trainer selects each arm's checkpoint by selection macro-F1.

The evaluator compares six policies per seed (head, overlapping mean,
maximum, top-three mean, functions, hybrid) at the same two-logit decision
point. It ranks the recipe/policy pair by mean MCC, then mean macro-F1,
then mean average precision across three matching seeds. The registered
seed 42 supplies the checkpoint for calibration, even if it is not the
highest-scoring individual seed. Standard deviations are sample standard
deviations across training seeds, not confidence intervals over projects.

The archived December 11 epoch-6 and epoch-7 weights are measured on the
same selection rows with 256/512 head and overlapping mean policies. Their
results are retrospective: the underlying development pool was used in
earlier research, and their original training and selection roles differ
from the V2.2 partition. They are not independent comparators.

All six training jobs completed, with epoch 3 selected in each. The
256-token head produced macro-F1 `.7053`, `.7714`, `.6512` by seed;
the 512-token head produced `.7410`, `.6786`, `.8867`. The 512-token
recipe reduced combined fitting/selection truncation from 1,984 to
1,749 records, but increased peak CUDA tensor allocation from about
2.83 to 4.18 GB. Trainer times were 71.0–71.8 seconds and
128.6–135.2 seconds, respectively. Overlength messages in the trainer
come from uncapped token counting; actual input batches stay bounded.

## Measured development selection (215 source records)

Values below are mean ± sample standard deviation over three seeds at
the default decision point, `score > .5`. See the comparison JSON for
accuracy, specificity, F1, MCC, both PR-area definitions, ROC-AUC,
calibration metrics and per-run confusion counts.

| Recipe / policy | MCC | Macro-F1 | Precision | Recall |
|---|---:|---:|---:|---:|
| 256 head | .488 ± .078 | .709 ± .060 | .907 ± .003 | .614 ± .109 |
| 256 sliding mean | .510 ± .071 | .707 ± .062 | .943 ± .013 | .582 ± .109 |
| 256 sliding max | .485 ± .078 | .709 ± .060 | .904 ± .008 | .616 ± .109 |
| 256 sliding top-3 | .501 ± .082 | .713 ± .065 | .920 ± .003 | .609 ± .116 |
| 256 functions | .466 ± .080 | .706 ± .052 | .878 ± .080 | .659 ± .140 |
| 256 hybrid | .506 ± .070 | .699 ± .062 | .950 ± .031 | .565 ± .114 |
| 512 head | .583 ± .172 | .769 ± .107 | .906 ± .004 | .722 ± .198 |
| 512 sliding mean | .555 ± .099 | .744 ± .070 | .940 ± .006 | .645 ± .117 |
| **512 sliding max** | **.583 ± .172** | .769 ± .107 | .906 ± .004 | .722 ± .198 |
| 512 sliding top-3 | .568 ± .109 | .754 ± .077 | .935 ± .007 | .667 ± .131 |
| 512 functions | .583 ± .041 | .779 ± .017 | .911 ± .029 | .737 ± .004 |
| 512 hybrid | .573 ± .116 | .754 ± .079 | .943 ± .011 | .659 ± .126 |

512 `sliding_max` and 512 `head` tied on aggregate classification
metrics at `.5` for all three seeds. Max won their tie on mean AP (`.9363` vs `.9360`),
and covered all source tokens instead of truncating 38 of the 215
records. The 256 head truncated 124. Function segmentation had slightly
higher macro-F1 and much lower seed variance than the winner, but
mean MCC was marginally lower (`.5826` vs `.5828`) and the parser fell
back to sliding on 109 records. These differences do not establish a
robust ranking across unseen projects. Hybrid increased specificity
relative to max (`.931` vs `.866`) with lower recall (`.659` vs `.722`).

Archived epoch-6 at 256 head scored `.959` macro-F1 and `.920` MCC;
archived epoch-7 at 512 sliding mean scored `.960` macro-F1 and `.922`
MCC. Both exceed the new mean on these rows. They were measured
retrospectively against their already-used development pool: 157 of the
215 selection records were in their original fitting split and the
other 58 were in their original validation split. Do not
interpret these values as independent evidence for either generation.
