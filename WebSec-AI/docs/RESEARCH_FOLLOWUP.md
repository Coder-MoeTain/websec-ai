# Research follow-up: shortcut ablation and independent holdout

## 1. Research question and protocol

[DiverseVul](https://doi.org/10.1145/3607199.3607242) reported weak transfer
to unseen projects. [PrimeVul](https://doi.org/10.1109/ICSE55347.2025.00038)
showed why de-duplication, chronological separation, and label quality matter.
The WebSec-AI question is narrower: **does a syntax-only representation reduce
the loss of macro-F1 on later, unseen project families relative to raw text?**
Project and temporal separation are not novel by themselves. This is a
testable extension of the existing benchmark, not a dissertation or novelty
claim.

The [frozen local protocol](../config/research/independent_holdout_v1.json)
uses a difference-in-differences: syntax minus raw macro-F1 on the independent
cohort, minus that same contrast on the in-domain reference. A practical effect
requires the lower limit of a paired 95% project-family bootstrap interval to
exceed `+0.05`. Resample families separately across cohorts and use common
draws for raw and syntax within each cohort. Report absolute scores alongside
the contrast: a narrower relative gap does not imply useful absolute accuracy.
Both cohorts need at least ten families contributing each true class, and the
independent cohort needs at least 30 families overall; these are reporting
gates, not a power calculation. `src/evaluation/project_transfer.py`
implements the statistic for an already adjudicated, aligned cohort.

The protocol digest is
`e21419ab6e0ebbe573e4c8ca1b2e7f1f3384f577f42a604e016679d5e8354180`.
This is a local freeze, not registration with an external registry. A
custodian must deposit and timestamp it before unblinding.

## 2. Executed exploratory analyses

**Syntax ablation.** Both TF-IDF classifiers were trained on the same 1,932
parseable training records and evaluated on the same 437 parseable test
records in 397 leakage groups. The syntax channel uses only Tree-sitter
grammar node kinds. It drops comments, masks identifiers and literal
contents, and retains syntax. It never feeds raw text in for a failed parse.
Coverage exclusions were 8 Java and 38 PHP records in training, and 4 Java
and 13 PHP records in test. The complete language counts are in the report.

- Raw code: **0.860** macro-F1.
- Syntax only: **0.627** macro-F1.
- Paired syntax-minus-raw difference: **−0.233** (95% group-bootstrap interval
  **[−0.280, −0.189]**).

The loss demonstrates sensitivity to the information removed on this
benchmark. It does not isolate identifier, string, or comment effects;
those features can encode real semantics as well as benchmark shortcuts.
The experiment only establishes performance on the parseable cohort, and
the exclusions are not evenly distributed across languages.

**Archived retired binary classifier comparison.** On the full 454-row test set, raw TF-IDF
scored **0.861** and the December 10 retired binary classifier predictions at `0.45` scored
**0.587**. The paired retired binary classifier-minus-TF-IDF difference was **−0.274** (95%
group-bootstrap interval **[−0.325, −0.229]**). The study verified the exact
archived report and threshold SHA-256 values, checkpoint lineage, validation
and test digests, row IDs, labels, and recomputed threshold decisions. It did
not load checkpoint weights or rerun inference. Neither `best.pt` nor
`last.pt` matched the pinned `88be9ab1defa…` digest in the inspected model
directory, so fresh evaluation with those weights is still blocked. This
comparison does not establish a general ranking of retired binary classifier and linear models.

## 3. Replication

Windows Python 3.12.10 and network-disabled Linux Docker Python 3.12.16
produced the exact same results digest
`32dec845dd50c083093140bffb511f8631d5bfa72cf7956eb48cb5413724b26a`.
Both used NumPy 2.1.3, scikit-learn 1.5.2, and the recorded Tree-sitter
versions. The Linux image was
`sha256:45815326348786eb19e16d76bf4380d616a05f9836fbb2a02f507e17393d07e8`.
The full files differ because they record their own environments. This
tests portability of the analysis, not independence of the training data.
The first Linux attempts failed on log-directory setup and permissions;
the verified runner gives only the non-root user a writable temporary log
mount. Input mounts and the container root filesystem remain read-only.

From the project root using an activated environment on Windows:

```powershell
python -m src.evaluation.shortcut_study --output reports/research/shortcut_study_windows_replay.json
.\scripts\replicate_research.ps1 -Output reports/research/shortcut_study_linux_replay.json
python -m pytest -o addopts= -q tests/test_research_followup.py tests/test_baseline_study.py tests/test_research_integrity_v7.py tests/test_research_quality.py
```

The focused regression suite passed **44 tests in 2.84 seconds**. The
[Windows result](../reports/research/shortcut_study_windows.json) and
[Linux result](../reports/research/shortcut_study_linux.json) are authoritative
for this analysis. The earlier `shortcut_study.json` is a preserved preflight
that under-counted PHP templates before parser handling was corrected.

## 4. Independent evaluation status: BLOCKED

The [holdout gate report](../reports/research/holdout_gate.json) records the
missing reference inventory and blinded candidate manifest. Previously
inspected SARD and Juliet subsets, and any dataset already considered during
development, cannot be substituted. The gate checks manifest binding,
chronology, repository/family overlap, exact code hashes, and clone groups.
A pass only means **eligible for custodian review**; it does not verify how
complete the records are or authorize unblinding.

The [collection-shift study](RESEARCH_COLLECTION_SHIFT.md) tests withholding
existing benchmark collections and measures how little matched training
exposure is feasible. It does not substitute for this independent holdout.
The [confirmatory workflow](RESEARCH_CONFIRMATORY_WORKFLOW.md) implements
registration, blinded prediction, and separate custodian-released scoring.

To supply the missing inputs:

1. The custodian records the complete reference universe used in train,
   validation, prior evaluation, and development. Group forks and related
   repositories under canonical family IDs, and compute clone identities
   using the same fixed process for both manifests. Record the repository date
   source and license evidence separately. The date cutoff is the latest
   attested reference date, not selected from candidate performance.
2. The custodian writes two JSON manifests. Both have `schema_version: 1`,
   `role` (`reference` or `candidate`), `protocol_sha256`, `identity_namespace:
   websec-custodian-identities-v1`, `attestation_id`, and `records`. Row
   identity fields are lowercase SHA-256 strings: `record_id`, `repository_id`,
   `project_family`, `content_sha256`, and `clone_group`. Each row includes an
   `observed_on` date (`YYYY-MM-DD`). Reference rows include an array of `uses`;
   candidate rows include `spdx_license`. Do not include source text or labels.
3. Keep gold labels and adjudication records separate. Resolve conflicts
   with two independent reviewers, retain disagreements and exclusions,
   and freeze the eligible cohort and model outputs before accessing labels.
   The protocol cannot rule out exposure through unknown pretraining corpora.

```powershell
python -m src.evaluation.holdout_gate --reference path/to/reference.json --candidate path/to/candidate.json --output reports/research/holdout_review.json
```

No external cohort was scored, no checkpoint or threshold was modified, and
no application target was contacted.
