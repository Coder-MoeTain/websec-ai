# Confirmatory study: blinded project-transfer evaluation

**Workflow: verified on synthetic fixtures. Independent study: BLOCKED.** The
fixtures test custody checks, model fitting, alignment, and inference of the
statistical contrast. They are not evidence of vulnerability detection quality.

## Research question and frozen design

Does a syntax-only representation reduce the loss in macro-F1 when moving from
the in-domain benchmark to later, previously unseen project families, compared
with raw-code TF-IDF? A smaller transfer gap can coexist with poor absolute
performance, so the report includes both absolute scores and confusion matrices.

The [frozen protocol](../config/research/independent_holdout_v1.json) retains its
SHA-256 `e21419ab6e0ebbe573e4c8ca1b2e7f1f3384f577f42a604e016679d5e8354180`.
The primary contrast is `(syntax − raw) on independent projects` minus
`(syntax − raw) in-domain`. The paired bootstrap draws project families 10,000
times, independently across cohorts and jointly within each cohort. The 95%
lower endpoint must exceed +0.05 macro-F1 to support the prespecified claim.
The floor is 30 independent families and at least 10 families contributing
to each class in each cohort. These coverage floors do not establish power.

The [study lock](../reports/research/confirmatory_lock.json) binds the frozen
split manifest, implementation file hashes, Python minor version, and research
dependencies. It pins 1,782 training rows and 391 in-domain test rows. Training
uses the frozen train split only; the two scored cohorts use the same
source-size and grammar screen. Historical synthetic rows are excluded.
The four arms are train-majority, source/language-only, raw-code TF-IDF, and
syntax-only TF-IDF. retired binary classifier is `NOT_RUN`: the archived predictions do not
cover the independent cohort, and a different checkpoint cannot substitute
for the registered one. No checkpoint, calibration, or live pipeline was changed.

## What the repository can establish

- The [field inventory](../reports/research/reference_provenance.json) audits
  2,875 frozen rows. None stores an observation date, commit date, or reviewer
  metadata directly. A commit field alone does not establish a record date.
- The [local Git audit](../reports/research/reference_snapshot_dates.json)
  resolved exact revisions for 2,161 rows: OWASP Benchmark Java (1,714),
  OWASP Benchmark Python (341), and BADASS (106). The other 714 are SARD (466)
  and synthetic rows (248). Revision dates do not show when these examples
  were observed, labeled, or included in development; no dates were imputed.
- The [eligibility report](../reports/research/holdout_gate.json) records both
  missing inputs: a complete attested reference inventory and a reviewed
  candidate manifest. The local inventory cannot certify prior development
  use, canonical project families, clone groups, or dates. The in-domain
  class-bearing family count also depends on those attested identities.

Published metadata was screened for possible data sources, not ingested:

- [JsVul](https://doi.org/10.5281/zenodo.18195838) is a possible source of
  function-level records. The mixed upstream datasets require per-record
  license and overlap review; a publication date is not a row observation
  date. JavaScript and TypeScript are not interchangeable under the frozen
  grammar screen.
- [RealVuln v1](https://huggingface.co/datasets/Kolega-Dev/RealVuln) reports
  26 deliberately vulnerable Python repositories, below the 30-family floor
  on its own. False-positive traps are not automatically clean function labels.
- [VulnBench 2.0](https://vulnbench.com/releases/2.0/data/) reports 20
  fixtures and a findings reference set; absence from that set is not proof
  of a negative at function level.

Treat these as leads only. A custodian needs to control specimen selection and
label access. Do not select datasets after looking at experimental outcomes.

## Reproduce the workflow

Run from the repository root in the locked Python environment. Use a private
study directory for custody inputs and predictions. Output paths must be new;
commands refuse to overwrite existing evidence.

1. **Freeze.** Recompute the checked-in study lock, if checking a new setup.
   The data and protocol hashes must match the preregistered artifacts.

   ```powershell
   python -m src.evaluation.confirmatory freeze --output study/lock.json
   python -m src.evaluation.confirmatory provenance --output study/provenance.json
   python -m src.evaluation.snapshot_dates --output study/snapshot_dates.json
   ```

2. **Register and screen.** A separate custodian produces the two blinded
   manifests using the [manifest schema](RESEARCH_FOLLOWUP.md#4-independent-evaluation-status-blocked).
   The reference must cover train, validation, prior evaluation, and
   development, including data outside the current split files. The candidate
   must postdate the latest attested reference observation and exclude
   synthetic or ambiguous samples. Use one canonical identity namespace across
   both; `content_sha256` hashes UTF-8 source after normalizing CRLF and CR to LF.
   When assigning candidate feature fields, don’t include label hints or
   adjudication metadata. Only licensed offline source should be exchanged.

   Provide `links.json` as `{"records":[{"sample_id": "...", "record_id":
   "..."}]}` with one entry per frozen row. Provide `features.json` as
   `{"records":[{"record_id":"...", "language":"...", "source":"...",
   "source_code":"..."}]}` with one entry per manifest candidate. The `source`
   value is a collection identifier, not an outcome label. Deposit the exact
   protocol and inputs in an external timestamped registration system before
   issuing `intake.json`. The receipt fields are `protocol_sha256`,
   `lock_sha256`, `reference_sha256`, `candidate_sha256`, `links_sha256`,
   `features_sha256`, `registered_at`, `registration_reference`, and
   `custodian_receipt_id`. Artifact SHA-256 values bind exact file bytes.

3. **Predict while blind.** The prediction environment receives no gold labels
   or adjudication files. It checks overlap, manifest eligibility, frozen-row
   source hashes and uses, and attachment bindings before fitting. Keep the
   `independent_excluded_before_labels` ledger. The custodian records the
   exact sealed predictions and screened cohort before releasing labels.

   ```powershell
   $studyInputs = @('--lock','study/lock.json','--reference','study/reference.json','--candidate','study/candidate.json','--links','study/links.json','--features','study/features.json','--intake','study/intake.json')
   python -m src.evaluation.confirmatory predict @studyInputs --output study/predictions.json
   ```

4. **Release and score.** Custodian gold is `{"records":[{"record_id":"...",
   "label":0, "reviewer_ids":["...","..."], "adjudication_reference":"..."}]}`
   for exactly the screened independent IDs. Retain the original decisions and
   adjudication evidence separately. The `release.json` fields are
   `protocol_sha256`, `intake_sha256`, `predictions_sha256`,
   `predictions_recorded_at`, `released_at`, `labels_sha256`, and
   `release_reference`. All receipt times use UTC `YYYY-MM-DDTHH:MM:SSZ`.
   The prediction deposit must be on or after registration and strictly
   before label release. Scoring checks the seal before opening gold,
   refuses missing or extra rows, and never refits models.

   ```powershell
   python -m src.evaluation.confirmatory score @studyInputs --predictions study/predictions.json --release study/release.json --gold study/gold.json --output study/result.json
   ```

Hashes verify file integrity and receipt consistency. They do not authenticate a
reviewer, prove when a receipt was created, guarantee blindness, establish
label validity, or rule out undocumented pretraining exposure. An independent
custodian and an external timestamped record are essential. Publish aggregate
results only; keep raw source and private review artifacts out of this repository.

## Verification run (2026-12-11 UTC)

- Windows: **60 passed in 8.31 s**, with no failures or skips, across the
  confirmatory, provenance, research follow-up, source-shift, baseline,
  integrity, and quality tests. The synthetic end-to-end fixture scored 60
  independent records across 30 artificial families. Negative tests reject
  gold fields in features, changed predictions, late seals, mismatched source,
  repeated reviewer identities, and incomplete or misaligned cohorts.
- Linux: **8 passed in 2.36 s**, with no failures or skips, for the confirmatory
  fixtures in image
  `sha256:45815326348786eb19e16d76bf4380d616a05f9836fbb2a02f507e17393d07e8`
  with `--network none`, a read-only root filesystem, and read-only input
  mounts. A separate run recomputed the real lock and matched all fields
  exactly, including dependency versions, data hashes, and both cohort counts.
- The running research console and passive worker remained healthy; the
  worker's Docker network mode was `none`.

The Windows command was:

```powershell
python -m pytest -o addopts= -q tests/test_confirmatory.py tests/test_snapshot_dates.py tests/test_research_followup.py tests/test_source_shift.py tests/test_baseline_study.py tests/test_research_integrity_v7.py tests/test_research_quality.py
```

The real lock file hash is
`430f8514a81f157ac35e180cb02862ca1be61da21e6b83f48e06953a01d8194c`.
No real independent predictions or score were generated.
