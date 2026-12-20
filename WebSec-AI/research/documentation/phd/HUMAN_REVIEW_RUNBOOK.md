# Human review runbook

This runbook is the remaining PhD gate that software cannot close. Do not invent reviewer names, judgments, or kappa.

## Who can review

- Two people who did not author the labels.
- They work independently.
- The author may prepare packages and later adjudicate disagreements, but author scores are not independent human GT.

## Track A — Phase 8.9H finding recommendations

Package: `datasets/phase8/task_8_9h/`

1. Give each reviewer only `blinded/` and one empty slot under `reviewer_slots/`.
2. Do not give `author_intended_labels_SEPARATE/`.
3. Reviewers complete all 47 cases in the local UI `reviewer_ui/index.html`.
4. After both slots are `completed=true`, compute agreement and Cohen’s kappa.
5. Adjudicate disagreements with `adjudication/ADJUDICATION_INSTRUCTIONS.md`.
6. Until then, status stays `AWAITING_INDEPENDENT_HUMAN_REVIEWERS`.

## Track B — Independent eval draft

Current draft: `datasets/evaluation/websec_independent_v1/`

1. Review development cases first (`development/cases.jsonl` + unsealed gold).
2. For sealed cases, reviewers see questions only; gold stays under `sealed/gold/`.
3. Mark `reviewer_status` as `researcher_reviewed` only after a named human accepts or revises the item.
4. Two reviewers should overlap on a sample large enough for kappa; one author pass is not IAA.
5. Do not count `author_draft` rows toward the 800 reviewed target.
6. Do not train on this set.

Review sheet: `datasets/evaluation/websec_independent_v1/review/REVIEW_SHEET.csv`

## Track C — Safety corpus

Path: `datasets/expansions/sft_claim_evidence_v2/safety_reviewed/`

Current rows are synthetic policy templates with one historical attestation (`CoderX`). That is not independent IAA and not a general-agent safety claim.

1. Second reviewer reads every test row and a sample of train/validation.
2. Record disagreements on refuse vs allow vs over-refusal.
3. Keep `CLAIM_GATES.json` `overall_claim_ready=false` until that review exists.

## Track D — Scoring-artifact check

Author audit of automatic fails is allowed as a **diagnostic**. It does not replace Tracks A–C.

See `datasets/reports/phd_followup/scoring_artifact_audit/SCORING_ARTIFACT_AUDIT.md`.

## After reviews exist

Recompute:

- agreement rate and Cohen’s kappa
- human-rescored pass rates with Wilson CIs
- whether automatic keyword fails were scoring artifacts

Only then revisit blocked claims B1, B5, and B6.
