# websec_independent_v1

Independent **evaluation** corpus (Task 6.32). Not for training.

- Development: `development/`
- Sealed cases (no gold): `sealed/cases/`
- Sealed gold (restricted): `sealed/gold/` — see `sealed/ACCESS.md`
- Build original seed: `python -m research.datasets.answer_quality_v3 build-evaluation`
- PhD follow-up append (preserves original IDs): `python -m research.datasets.answer_quality_v3.append_phd_eval_expansion`

Gold access: `research.datasets.answer_quality_v3.sealed_access` (audited).

Status remains **draft_incomplete**. Author drafts do not count as reviewed. See `review/REVIEW_SHEET.csv` for empty dual-slot human review rows.
