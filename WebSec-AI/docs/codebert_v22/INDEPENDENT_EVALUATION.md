# CodeBERT V2.2 independent repository evaluation

**BLOCKED — no fresh custodian-reviewed evaluation package was available.**
The historical test split has prior development uses and was not mounted,
rescored or used to select policies. No independent Java, PHP, Python,
JavaScript, CWE or aggregate performance is available.

The [frozen model registry](../../reports/codebert_v22/model_registry.json)
binds dataset `1.0.0`, the exact selected checkpoint digest, tokenizer,
calibration revision and context policy. The [holdout
protocol](../../config/codebert_v22_holdout.json) controls independent
scoring from that revision; it does not adopt the earlier classical
study's primary contrast. The earlier blinded manifest checker is used
only for repository, family, exact content, clone, and chronology checks.

1. A separate custodian links **all** V2.2 fit, selection and calibration
   records to the attested prior-use inventory and includes other known prior
   training, evaluation and development sources. Prepare `reference.json`
   and `candidate.json` using the [manifest
   schema](../RESEARCH_FOLLOWUP.md#4-independent-evaluation-status-blocked).
   Supply `links.json` with `{"records":[{"sample_id":"…","record_id":"…"}]}`
   and `features.json` with `{"records":[{"record_id":"…","source_code":"…","language":"…"}]}`.
   The intake verifies development source and role against the inventory
   without requiring the historical test bytes.
2. Deposit the exact package before inference. `registration.json` must
   include the byte-digest `bindings` specified by
   `src/evaluation/codebert_v22_holdout.py`, `registered_at` in UTC,
   `external_registration`, and explicit `reference_inventory_complete`
   and `licenses_and_label_review_attested` confirmations.
3. Give the predictor only the blinded package. Run
   `.\scripts\run_codebert_v22.ps1 -Phase holdout-predict -CustodyBundle <path>`.
   It computes no test metrics, fits no parameters and never opens gold.
   The custodian deposits the output predictions before releasing labels.
4. In a separate scoring bundle include the same registered inputs,
   the deposited `predictions.json`, `release.json`, and `gold.json`.
   Release fields are `registration_sha256`, `predictions_sha256`,
   `labels_sha256`, `predictions_deposited_at`, `labels_released_at`, and
   `release_reference`. Use `YYYY-MM-DDTHH:MM:SSZ` timestamps. Each gold record
   has `record_id`, `label_status`, `label`, `reviewer_ids`,
   `adjudication_reference`, and `cwe` (nullable, verified positive only).
   Run `-Phase holdout-score -CustodyBundle <path>`. The scorer verifies
   prediction bytes, identity, and release ordering before reading gold.

Synthetic and uncertain records are excluded from metrics and make the
result a quarantined-subset report. Verified decisions need at least two
distinct reviewers and an adjudication reference. Insufficient language
support suppresses language metrics. Verified positive CWE groups can
provide binary recall only, not CWE classification. Percentile intervals
resample project families. Coverage floors are not power calculations
and neither fixtures nor a future one-shot report grant production approval.
