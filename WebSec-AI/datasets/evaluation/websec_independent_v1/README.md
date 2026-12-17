# websec_independent_v1

Independent **evaluation** corpus (Task 6.32). Not for training.

- Development: `development/`
- Sealed cases (no gold): `sealed/cases/`
- Sealed gold (restricted): `sealed/gold/` — see `sealed/ACCESS.md`
- Build: `python -m research.datasets.answer_quality_v3 build-evaluation`

Gold access: `research.datasets.answer_quality_v3.sealed_access` (audited).
