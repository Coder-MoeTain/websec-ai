# WebSec-AI research baseline study

## Phase 1 — Run and verify the platform

On 2026-12-11, both the console and passive worker were built and started using
Docker Compose (Docker Engine 29.1.2). The console is bound to
`http://127.0.0.1:8765`; container inspection reported `healthy` for both
services and `NetworkMode=none` for the worker. `/`, `/health/live`,
`/health/ready`, and `/health/passive` returned HTTP 200.

An authenticated upload of the hand-authored `tests/fixtures/zap/offline-headers.har`
completed in one worker attempt (`59c472273b364351aab61cdee8dfb9b8` in the
`websec-research` Compose volume). The same idempotency key returned the same
job, three audit events were recorded, and JSON, HTML, and Markdown exports
returned HTTP 200. No saved requests were replayed or sent to a target. This
smoke test does not verify a real ZAP session or change the V12.3 release verdict.

## Phase 2 — Audit the research inputs

The current train, validation, and test files contained 1,978, 443, and 454
records, respectively. Their record counts and SHA-256 digests matched the
manifest. Reconstructing the existing grouping algorithm produced 2,584
groups, zero groups spanning splits, no duplicate sample IDs, and zero exact
source matches across splits after normalizing line endings. These checks cover
recorded identities and clustering metadata; they do not prove that unrecorded
clones or dataset-specific shortcuts are absent.

The original statistics paths bootstrap individual records, which can count
related samples as independent. The current benchmark is also imbalanced
across collection sources: 296 of 454 test records come from the Java or
Python OWASP Benchmark collections, and 46 are marked synthetic. Results on
this already-inspected test set are exploratory. The SARD cross-project slice
overlaps the in-domain test and is not an independent replication.

The checkpoint at the default path had digest prefix `4c46df6fac8b`, whereas
the saved `0.45` threshold refers to `88be9ab1defa`. The study did not use
retired binary classifier or alter either artifact.

## Phase 3 — Implement and execute the baseline comparison

Question: on this fixed in-domain benchmark, how much macro-F1 does raw code
add over a model that only knows dataset source and language?

- **Negative controls:** the training-majority rule and class-balanced
  logistic regression on declared source and language. The latter is a
  shortcut diagnostic, not a deployable detector.
- **Code baseline:** train-only TF-IDF word unigrams/bigrams and class-balanced
  logistic regression. No model selection, threshold tuning, or feature fitting
  uses validation or test. The complete model settings and input and
  implementation hashes are in the JSON record.
- **Primary analysis:** pooled binary macro-F1 on the unchanged test set and
  the paired difference between code and source/language models. Predicted-class
  absence yields zero F1 for that class when truth contains both classes.
  Single-class truth is not scored for macro-F1.
- **Uncertainty:** 2,000 seed-42 percentile bootstrap resamples of complete
  recorded leakage groups, with the same draws used for each model and the
  paired contrast. This estimates uncertainty conditional on this dataset and
  these fitted models. It is not uncertainty over training seeds, collection
  sources, or production projects. Intervals require at least 20 groups and
  100 evaluable draws; draws missing either class are excluded and the valid
  count is reported.
- **Sensitivity analysis:** score the same fitted models on nonsynthetic test
  records. This does not remove synthetic examples from training and does not
  turn benchmark records into real-world observations.

On 454 test records in 410 groups, macro-F1 was **0.354** for majority, **0.513**
for source/language, and **0.861** for raw code. The paired raw-code improvement
over source/language was **+0.348** (95% group-bootstrap interval
**[+0.296, +0.402]**). On the 408 nonsynthetic test records, the paired
difference was **+0.341** (**[+0.290, +0.398]**). The raw-code model may still
learn benchmark-specific names, comments, or templates. These results establish
neither real-world detection accuracy nor superiority to retired binary classifier, Semgrep, or
CodeQL.

## Phase 4 — Reproduce and verify

```powershell
python -m src.evaluation.baseline_study --output reports/research/baseline_study_replay.json
python -m pytest -o addopts= -q tests/test_baseline_study.py tests/test_research_integrity_v7.py tests/test_research_quality.py tests/test_v2.py
```

The CLI refuses to overwrite an existing report. The generated
[baseline study JSON](../reports/research/baseline_study.json) and a second run
were byte-identical on Python 3.12.10, NumPy 2.1.3, and scikit-learn 1.5.2:
SHA-256 `75f5ea7290bba05bb7c848f85c0d867c4c55f3772a30d7d25ef1cbf07eae2c95`.
The selected regression suite passed **45 tests in 39.77 s**. It is not the full
release suite; the host also emitted known Windows native ML exception
diagnostics during the existing tests. The new baseline runner does not load
PyTorch or retired binary classifier weights.

## Next phases — Requirements for credible generalization claims

The [research follow-up](RESEARCH_FOLLOWUP.md) reports the completed offline
ablation, archived retired binary classifier comparison, and Linux replication. It separately
records the blocked independent-cohort gate.

1. **Independent confirmatory data:** reserve previously unseen, licensed
   projects by repository and time, and register the primary outcome, unit of
   analysis, inclusion criteria, and practical effect size before unblinding.
   Record disagreement and adjudication for labels. Do not select or tune a
   model on the current in-domain test or call the previously used Juliet set
   newly held out.
2. **Artifact and shortcut ablations:** recover a verified checkpoint/threshold
   pair before comparing retired binary classifier on the same eligible cohort. Fit every
   baseline on identical training data, include code with benchmark markers
   removed under a reviewed transform, and test dataset-source and language
   shifts separately. Record tool coverage and abstention rather than silently
   counting unsupported inputs as negatives.
3. **Replication:** freeze data, checkpoint, validation-only operating point,
   tool versions, and model seeds. Estimate paired uncertainty at the project
   level on the independent cohort, report excluded records and missingness,
   and repeat on a second environment. Report negative results and limitations
   alongside point estimates.
