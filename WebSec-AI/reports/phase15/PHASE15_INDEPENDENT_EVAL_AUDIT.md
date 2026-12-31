# Phase 15 independent evaluation audit

## Status

- Dataset: `websec_independent_v1`
- Manifest status: `draft_incomplete`
- `n_reviewed` remains `0`
- Gold opened by this audit: `false`

## Counts

| Slice | n |
| --- | ---: |
| Total cases | 56 |
| Original rows (`indv1-` hash IDs) | 28 |
| Later expansion rows (`indv1-phd-*`) | 28 |
| Development | 12 |
| Sealed cases | 44 |
| Review sheet rows | 112 |
| Review sheet completed=true | 0 |

The original 28 and later 28 expansion rows are both present (`28` + `28` = `56`).

## Integrity

| File | SHA-256 | Manifest match |
| --- | --- | --- |
| development/cases.jsonl | `c76c7dc2c761e944d848b5f7b60a153a672e813c328f9359bf5e79937e7ba57a` | True |
| sealed/cases/cases.jsonl | `addf0277ff5eec183640303eb45ed767baad6edd89231e35e5b56441b49ee52f` | True |
| sealed/gold/gold.jsonl (bytes only) | `0d0195433aa83eb98b02de462e145bb8ed6986b73e961bbeff094f3c77589965` | True |

Gold contents were not read. Training must not load the 56 cases.

## Duplicate, contamination, provenance

- Unique IDs: True
- Duplicate questions: none
- Exact question overlap with Phase 5: none
- reviewer_status: {'author_draft': 56}
- annotation_status: {'draft': 56}
- source_version: {'task_6_32_independent_seed': 28, 'phd_followup_eval_expansion': 28}
- retrieval_date_utc: {'2026-12-17': 28, '2026-12-20': 28}

All rows remain `author_draft`. Author drafts do not count as reviewed.

The earlier contamination audit dated 2026-12-17 covered the original 28-row draft. This Phase 15 pass rechecked the current 56 case questions without unsealing gold.
