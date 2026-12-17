# Research validity report

Generated: 2026-11-30T09:29:29.258575+00:00

## Executed

- Validation threshold isolation: YES (threshold=0.35)
- Juliet historical STALE marking: YES
- Juliet production re-eval (full-context; windows skipped in this gate): status=completed
- Raw ROC-AUC: 0.27966200466200464
- Sanitized ROC-AUC: 0.7702797202797204
- Checkpoint SHA-256: dbdb28ee31e2c2619ca74f4c72b65cfc5d8a774690aad1e5d58d365e6aa19481
- Sanitized split SHA-256: 5157add82568d960c6de75367d283531d8f00ae3406aa86150f454be171246a7

## Disclosures

- Cross-project metrics are a subset of in-domain test.
- Language slices are not LOLO.
- Partially verified CVE rows are not confirmed incident GT.
- Overlapping-window Juliet pass was skipped in this production gate run (NOT_VERIFIED here).

## Publication ready

False
