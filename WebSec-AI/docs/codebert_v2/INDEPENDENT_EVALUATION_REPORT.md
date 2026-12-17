# Independent evaluation

**BLOCKED — no untouched, custodian-reviewed evaluation cohort is available.**
The historical 454-row `test.jsonl` was not mounted by this project. The
December 11 trainer's statement that it did not read that file is accurate
for that training job; it does not make the file globally untouched.
Historical [shortcut and holdout studies](../RESEARCH_FOLLOWUP.md) and model
evaluation artifacts already used it. Historical Juliet results and previously
inspected CVE-related data also cannot substitute for a fresh cohort.

The [independent holdout gate](../../reports/research/holdout_gate.json) lacks
the attested prior-use inventory and candidate manifest. A custodian needs
to bind a licensable project-family disjoint cohort and reviewed binary labels
with chronology, clone screening, dual independent review and adjudication.
The [custodian workflow](../RESEARCH_CONFIRMATORY_WORKFLOW.md) currently
scores a classical syntax-vs-raw study. It does **not** attest an independent
CodeBERT score. Before opening CodeBERT labels, separately register the exact
checkpoint, tokenizer, preprocessing, aggregation, calibrated threshold,
evaluation code, corpus and reporting plan.

The [verified candidate evidence seal](../../reports/codebert_v2/evaluation/9ea59b52a48c3ab8-536a99827cf0_frozen.json)
validates the exact experiment digest,
calibration revision, inference policy, tokenizer/architecture files,
evaluator source, and CPU/CUDA checks. It is not corpus registration or
permission to unblind. A CodeBERT-specific custodian scoring adapter and
gold data are not included in this seal. Do not use the classical study's
release or prediction receipts for this model.

**VERIFIED on a synthetic fixture only:** the post-release metric helper
in `src/evaluation/codebert_v2_holdout_metrics.py` consumes already
aligned, custody-verified scores and labels. It reports binary/ranking
metrics, suppresses unsupported language slices, reports only
vulnerable-class recall for verified positive CWE groups (not CWE
precision), and computes fixed-threshold project-family bootstrap
intervals with valid-draw counts. The helper does not read files,
implement label release, or declare an independent result.

The new registration should bind the verified labels separately from
source-only inference inputs. Preregister vulnerable-class precision,
recall and specificity plus accuracy, balanced accuracy, F1, macro-F1,
weighted F1, MCC, confusion counts, FPR/FNR, ROC-AUC and PR-AUC (state
whether average precision or trapezoidal area). Report language support
for Java, PHP, Python, JavaScript and other languages; mark small or
one-class groups as insufficient evidence. Use verified CWE only and
state which denominators include neither unclear label nor missing CWE.
Use project-family bootstrap intervals with a fixed seed and preserve
the number of valid replicates. Register all support rules and release
targets with the custodian before obtaining gold labels.

No independent accuracy, AP, per-language, per-CWE, or confidence interval
is available for V2. Any grouped intervals in the error-analysis artifacts
are conditional descriptions of the development calibration cohort and fixed
threshold, not uncertainty estimates for an independent study. Positive
model labels are advisory signals and do not confirm vulnerabilities.
