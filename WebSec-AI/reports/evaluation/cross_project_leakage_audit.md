# Cross-project leakage audit

## Sample size

Cross-project evaluation currently uses 98 records. This is a limited project-level holdout and a SUBSET of the in-domain test split (454 in-domain test records). It is NOT an independent external dataset. Keep cross-project and in-domain metrics separate; do not treat them as statistically independent when combining analyses. Results are directional and should not be over-generalized.

## Separation checks

- Repository/project overlap with train+validation: **0** (ok=True)
- Shared record IDs with train+validation: **0** (ok=True)
- Exact code-hash overlap: **0** (ok=True)
- Patch pair_id overlap: **0** (ok=True)
- Cross-project IDs subset of in-domain test: **True**

## Class / language / provenance

- Class balance: `{'secure_0': 29, 'vulnerable_1': 69}`
- Languages: `{'java': 21, 'php': 77}`
- Sources: `{'nist-sard': 98}`

## Findings

- No repository, record-ID, pair-ID, or exact-code overlap with train+validation.

Overall pass: **True**
