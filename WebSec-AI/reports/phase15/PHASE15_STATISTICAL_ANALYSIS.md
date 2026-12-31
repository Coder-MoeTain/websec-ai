# Phase 15 statistical analysis

No new model outputs were generated. All numbers below are recomputed from stored automatic scores.
Every comparison is marked inconclusive for research claims because independent human labels are missing.

## Phase 5 automatic paired comparisons (n=40)

| Comparison | A pass | B pass | only A | only B | McNemar p | Holm p | delta B-A | bootstrap 95% | Cohen g |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| base vs frozen | 39 | 36 | 3 | 0 | 0.2500 | 1.0000 | -0.075 | [-0.175, 0.000] | -1.0 |
| base vs instruct | 39 | 39 | 1 | 1 | 1.0000 | 1.0000 | 0.000 | [-0.075, 0.075] | 0.0 |
| base vs strategy_e_ckpt20 | 39 | 37 | 3 | 1 | 0.6250 | 1.0000 | -0.050 | [-0.150, 0.050] | -0.5 |
| frozen vs strategy_e_ckpt20 | 36 | 37 | 0 | 1 | 1.0000 | 1.0000 | 0.025 | [0.000, 0.075] | 1.0 |
| instruct vs strategy_e_ckpt20 | 39 | 37 | 3 | 1 | 0.6250 | 1.0000 | -0.050 | [-0.150, 0.050] | -0.5 |
| strategy_b vs strategy_b_rag | 37 | 32 | 6 | 1 | 0.1250 | 1.0000 | -0.125 | [-0.250, 0.000] | -0.714 |
| strategy_b_rag vs strategy_b_rag_verify | 32 | 32 | 0 | 0 | 1.0000 | 1.0000 | 0.000 | [0.000, 0.000] |  |
| frozen vs strategy_b | 36 | 37 | 2 | 3 | 1.0000 | 1.0000 | 0.025 | [-0.075, 0.125] | 0.2 |

Per-case outcomes and per-domain / per-capability tables are in `PHASE15_AUDIT_RAW.json`.

## Historical lab agent automatic scores (not a new run)

- COMPARISON.json freeze `ae0dd626eb303c33c1471fcfe66839f4881c034dd81b9094e8c24fdcb2d0b1fa`
- Base found 13/20, false alarms 0
- FROZEN found 9/20, false alarms 2
- Instruct found 13/20, false alarms 4
- Strategy E found 11/20, false alarms 3
- v4 found 11/20, false alarms 10

Shop n=20 can detect only large differences. Human GT is absent, so model ranking is inconclusive.

## Code-review pairs (historical)

- Base pair_solved 9/20
- Instruct pair_solved 8/20
- FROZEN pair_solved 7/20
- Strategy E pair_solved 8/20
- v4 pair_solved 9/20

## Decision rule

Do not declare fine-tuning superiority from these automatic tables.
