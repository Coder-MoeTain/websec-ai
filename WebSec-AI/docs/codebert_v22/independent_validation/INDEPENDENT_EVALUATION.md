# V2.2 independent repository evaluation

**Blocked; no external estimates or intervals.** No custodian provided a
complete prior-use inventory and two disjoint reviewed cohorts. No final
test source or labels were used to choose a policy or threshold.
The [model identity](MODEL_INTEGRITY.md) is frozen to seed 42, development
dataset `1.0.0`. External dataset versions are assigned at custody
registration; neither currently exists in this package.

## Frozen design

All five policies use the same checkpoint and the same verified examples:
512 Sliding Max, Head, Sliding Mean, Functions, and Hybrid. Maximum and
mean use identical window scores. At `score >= .5` the primary comparison
is paired Sliding Max minus Head MCC. Other policy contrasts are descriptive.
Sliding Max is also evaluated separately at the externally frozen threshold;
that result is not used as the primary policy comparison.

Report accuracy, precision, recall, specificity, positive and macro-F1,
MCC, ROC-AUC, average precision, trapezoidal PR-AUC, FPR, and FNR. Percentile
95% intervals resample complete project families with 2,000 paired draws
and RNG seed 42. A metric's interval is suppressed if fewer than 95% of
replicates define it. These intervals address variability across sampled
project families, not across model training runs or population changes.
The verified cohort needs at least 30 project families and 10 with each
class. Language slices are descriptive and require 10 records and five
families per label; lower support is marked insufficient. Synthetic and
uncertain counts are separate, never pooled into verified performance.

## Custodian handoff

Use the [frozen plan](../../../config/codebert_v22_independent_comparison.json)
and [eligibility gate](../../../config/research/independent_holdout_v1.json).
Keep raw source, review material, and receipts outside the repository.
Hashes below are SHA-256 of exact file bytes, not reserialized JSON.

1. Provide `reference.json`, `calibration_manifest.json`, `test_manifest.json`,
   and `links.json`. Use the eligibility manifest schema with the `reference`
   role for prior use and `candidate` for each new cohort; link every frozen
   development `sample_id` to its canonical reference `record_id` using the
   envelope `{"records":[...]}`. Use canonical repository, project-family,
   clone, content and record identities and observation dates; the runner
   verifies that each link agrees with the known source hash and recorded role.
2. Run `.\scripts\run_codebert_v22_independent.ps1 -Phase bindings -CustodyBundle <path>`.
   Externally register the returned bindings plus `calibration_features_sha256`,
   `calibration_gold_sha256`, `test_features_sha256`, and the custodian's
   sealed `test_gold_sha256` commitment. In `registration.json`,
   include the complete `bindings` object, set `reference_inventory_complete`
   and `licenses_and_label_review_attested` to true only after verification,
   and record `external_registration`, `calibration_dataset_version`,
   `test_dataset_version`, `registered_at`, and `device` (`cpu` or `cuda`).
   Timestamp fields use UTC `YYYY-MM-DDTHH:MM:SSZ` and reference an
   independently controlled record. Hashes alone cannot prove custody.
3. Use features files with `record_id`, `source_code`, and `language` per row.
   Gold rows use `record_id`, `label_status`, `label`, `reviewer_ids`,
   `adjudication_reference`, and `cwe` (annotation only, nullable).
   Each file uses `{"records":[...]}`. Verified binary labels require two
   distinct reviewers and adjudication. Keep `test_gold.json` unmounted
   and absent from the calibration and test-prediction bundles.
4. Run `calibrate` with the same wrapper (`-Cuda` if the receipt says `cuda`).
   Deposit the output as `calibration_result.json` without edits. The custodian
   externally freezes it then adds `freeze.json` with `registration_sha256`,
   `calibration_result_sha256`, `external_freeze`, and `frozen_at`.
5. Run `predict` in the same model runtime as calibration, using the sealed,
   label-free bundle. Deposit the unmodified
   `predictions.json` with the custodian. Only after deposit may the custodian
   release `test_gold.json` and `release.json` containing `registration_sha256`,
   `freeze_sha256`, `predictions_sha256`, `labels_sha256`,
   `predictions_deposited_at`, `labels_released_at`, and `release_reference`.
   The test gold must match the commitment from registration.
6. Run `score` in the custodian environment, retain the sealed inputs, and
   publish the aggregate report. The wrapper uses Linux Docker with networking
   disabled, read-only inputs, and exclusive output files. No receipt
   approves production promotion.

Fixture tests exercise the chronology, overlap checks, sealing, and paired
statistics. Fixtures and development device smokes are not independent
evaluation and never enter a published test score.
