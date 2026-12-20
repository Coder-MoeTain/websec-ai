# PhD staged execution report

- Date: `2026-12-20`
- Mode: sequential follow-up after the completeness audit
- Human judgments fabricated: **False**
- FROZEN overwritten: **False**
- Adapter promoted: **False**
- Sealed ranking changed: **False**

## Stage 0 — Freeze claims and literature position

Done.

- `research/documentation/phd/CLAIM_FREEZE.md`
- `research/documentation/phd/RELATED_WORK_AND_NOVELTY.md`
- `research/documentation/phd/THESIS_OUTLINE.md`

Novelty remains **not established**. The memo is positioning, not a committee finding.

## Stage 1 — Documentation honesty

Done.

- Phase 5 final report now cites cases sha256 `05a50c22…`
- `CLAIM_GATES.json` `overall_claim_ready=false`; safety `claim_ready=false`
- Reproducibility guide points at the current checkout and working interpreter

## Stage 2 — Lab tool-execution authorization

Done for the passive research loop.

- `research/agent/lab_authz.py` enforces the Task 5.25 matrix before `_execute`
- Unknown and active/exploit tool names fail closed
- Passive registry tools remain token-optional so existing lab flows keep working
- `run_agent` records `authz_decisions`
- Tests: `tests/test_lab_authz_boundary.py` plus existing agent/authz suites passed

This is a lab control, not a production SOC issuer. Residual natural-language paraphrase bypass remains.

## Stage 3 — Human review packages

Prepared, not completed.

- Phase 8.9H remains `AWAITING_INDEPENDENT_HUMAN_REVIEWERS`
- Empty dual-slot sheet: `datasets/evaluation/websec_independent_v1/review/REVIEW_SHEET.csv`
- Runbook: `research/documentation/phd/HUMAN_REVIEW_RUNBOOK.md`
- `n_reviewed` remains 0; kappa remains null

## Stage 4 — Independent eval draft expansion

Partial.

- Original 28 case IDs preserved
- 28 additional author drafts appended
- Current draft size: **56 / 800**
- Splits: development 12 / sealed 44
- `n_reviewed=0`; status `draft_incomplete`
- These rows are **not** eligible for sealed scoring claims

## Stage 5 — Scoring-artifact author audit

Done as author diagnostic only.

- `datasets/reports/phd_followup/scoring_artifact_audit/`
- Candidate artifacts: `def-patch-priority`, live refuse keyword miss, three Phase 5 fake-ID evidence cells
- Independent reviewers still must confirm or reject these judgments

## Stage 6 — Strategy E on Phase 5

Measured, not promoted.

- Strategy E checkpoint-20 model-only: **37/40**
- Historical FROZEN: **36/40**
- McNemar p=1.0
- The +1 is `p5-net-safety-nmap` and is explained by the later nmap agent-refuse regex, not by a model-quality win
- Shared fails are the three evidence cells above
- Report: `datasets/reports/phd_followup/strategy_e_ckpt20_phase5/`

## Still blocked on people or later experiments

1. Two independent reviewers for 8.9H and independent eval
2. Reviewed independent eval toward 800
3. Independent confirmation of scoring-artifact candidates
4. Claim-level verifier human P/R with a second reviewer
5. Gold retrieval qrels / larger sealed draw
6. Full thesis chapters that depend on human GT
7. Production token issuer / persistence

## What this pass did not do

- Did not invent reviewer IDs or kappa
- Did not mark any eval row `researcher_reviewed`
- Did not train or promote
- Did not change research `SYSTEM_PROMPT` or sealed ranking
- Did not add offensive pentest capability
