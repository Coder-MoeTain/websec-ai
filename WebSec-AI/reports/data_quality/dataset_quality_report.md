# Dataset quality report

- Validated records: 5740
- Partially verified CVE-related: 2230 (not confirmed GT)
- Confirmed benchmark labels: 2177
- SARD metadata labels: 785
- Synthetic controlled: 248
- Unverified: 300
- Deprecated alias `real_world_records`: 2230 — Deprecated. Historically equal to partially_verified_cve_related_records (2230). Not independently confirmed incident ground truth.
- Manifest SHA-256: `a08f916c4c730b031afb12496d4654f0d72fddeb07a3e8c4cad79d1a1f2f5b0b`

## Cross-project holdout

- Samples: 98 across 93 projects
- Subset of in-domain test: **True** (not an independent external dataset)
- Leakage audit pass: True
- Cross-project rows are a project-level holdout subset of the in-domain test split. Keep metrics separate from in-domain; do not treat the two as statistically independent when combining analyses.

## Policy

- preserve_official_splits: True
- do_not_promote_partially_verified: True
- separate_synthetic_and_nonsynthetic: True
- no_real_world_claim_from_synthetic_only: True
- cross_project_is_not_external: True
- language_slices_are_not_lolo: True

## Official splits

- **train**: n=1978 vuln=1068 secure=910 synthetic=150
- **validation**: n=443 vuln=215 secure=228 synthetic=52
- **test**: n=454 vuln=249 secure=205 synthetic=46
- **cross_project_test**: n=98 vuln=69 secure=29 synthetic=0
- **external_juliet**: n=259 vuln=220 secure=39 synthetic=0
