# CodeBERT V2 release acceptance

**RESEARCH MODEL — NOT READY**

| Area | Status | Evidence |
|---|---|---|
| Historical checkpoint preservation | PARTIAL | Archived epoch 3 and verified epoch 7 preserved by digest; December 10 rollback bytes missing. Local vault files are read-only and hash checked, not WORM. |
| Dataset quality and leakage | PARTIAL | Class/source analysis and clone screening completed; 11 near-duplicate pairs and shared project IDs prevent unseen-project claims. Gold labels remain unadjudicated. |
| Baseline reproduction | VERIFIED | Exact seven-epoch validation macro-F1 trajectory in the isolated CUDA environment. |
| Context experiments | VERIFIED | Source head, sliding, overlap and function policies compared on reused validation; aggregation changes precision and recall substantially. |
| Controlled training | VERIFIED | Five three-epoch arms executed; the best new arm did not outperform the strongest archived context policy on the reused selection cohort. |
| Candidate development calibration | VERIFIED | 512-token head, threshold `0.2990094721317291`, 70.7% precision, 70.7% recall on 97 calibration rows. One calibration project overlaps fitting. Not a qualification result. |
| Linux CPU/CUDA smoke compatibility | VERIFIED | Two fixtures; identical predictions and maximum observed score delta `1.1921e-7`. |
| Independent evaluation and external transfer | BLOCKED | No reviewed blinded holdout or complete prior-use inventory. The historical test file was used in prior research and this study did not reopen it. |
| Post-release statistics on real gold | IMPLEMENTED BUT NOT VERIFIED | The helper passed a fixture; custody-verified CodeBERT predictions and labels are unavailable. |
| Error mechanism attribution | PARTIAL | Aggregate development errors measured; causal interpretation and adjudicated examples are missing. |
| Native Windows | FAILED | The native PyTorch run emitted an access violation diagnostic; a process exit of zero does not clear it. |
| Production threshold and rollback | BLOCKED | Live weights predate this study's changes and already differ from the digest bound to the `0.45` threshold. Production Detect fails closed. Restore only original weights with their matching digest and release evidence. |
| Dashboard comparison | NOT IMPLEMENTED | Research remains offline; no application UI or live service changes. |

No checkpoint, threshold, tokenizer, or inference route was changed in the
live application. The separate registry has no promotion path and cannot
serve a production inference request. Threshold and policy selection did
not use test data. Binary scores remain advisory rather than confirmed
security findings.

Research candidate: `codebert-v2-20261211-source-512`, epoch 3,
SHA-256 `9ea59b52a48c3ab8e7521b9b2333eb6e218254b493b07b2ab5c03bd905bd86eb`.
The [versioned registry record](../../reports/codebert_v2/model_metadata/9ea59b52a48c3ab8-536a99827cf0.json)
is `EVALUATION_PENDING`, not `VALIDATED` or `PRODUCTION`.
Other experimental weights are not registered for threshold-based use;
each would require its own calibration before consideration. The archive's
sliding mean is a useful comparator, and it outscored the candidate on
reused selection data. This work does not establish that the candidate
improves real-world vulnerability detection.

To reopen acceptance: obtain the exact December 10 bytes and verify
rollback; obtain custodian-reviewed evaluation data with complete prior-use
inventory; register acceptance targets before seeing holdout labels; and
run the fixed scoring protocol once. Review per-language support, verified
CWE groups, project-level uncertainty and real-world errors before a pilot
decision. A favorable calibration curve or validation F1 is not a waiver
for any of these gates.

## Phase evidence

- **A — Preservation:** inspected checkpoint exports, archived ZIPs,
  tokenizer/model metadata, validation reports, and threshold bindings.
  Published the [lineage](MODEL_LINEAGE.md), vault inventory and research
  lineage registry. Exact December 10 rollback is still blocked.
- **B — Dataset:** inspected the frozen development split manifest, records,
  schema and grouping/normalization code. Ran the [provenance and clone
  audit](DATASET_QUALITY_AUDIT.md). Kept exclusions outside fitting.
- **C–E — Training and context:** inspected original trainer, decoder
  decision logic and archived run records. Added the isolated runner,
  research objectives and segmenter. See [training](TRAINING_EXPERIMENT_REPORT.md)
  and [context](CONTEXT_WINDOW_EXPERIMENTS.md) for experiments and results.
- **F/H — Calibration and errors:** used recorded development labels
  only; added [operating-point](THRESHOLD_CALIBRATION_REPORT.md) and
  [error-slice](ERROR_ANALYSIS_REPORT.md) evidence.
- **G — Independent evaluation:** inspected prior access and the
  [holdout gate](INDEPENDENT_EVALUATION_REPORT.md). Ran no historical or
  independent test scoring. Custody inputs and formal CodeBERT scoring
  remain blocked.
- **I/J — Integration and decision:** verified the existing live threshold
  resolver, kept registry offline, and tested the
  [inference compatibility](INFERENCE_COMPATIBILITY_REPORT.md) and
  [reproduction workflow](REPRODUCIBILITY_REPORT.md).

Implementation files are `src/evaluation/codebert_v2_*.py`,
`scripts/run_codebert_v2.ps1`, `tests/test_codebert_v2.py`, and the
objective-selection change in `src/training/train.py`. The production
default objective is unchanged. Training artifacts live under
`reports/codebert_v2/experiments/`; that directory contains the separate
per-run checkpoint directories and recorded configurations. The other
evidence lives under `reports/codebert_v2/{model_metadata,calibration,evaluation,error_analysis}/`.
