# Thesis outline (working)

Title: *Design and Evaluation of an Evidence-Grounded, Tool-Using Large Language Model Agent for General Cybersecurity Assessment*

This outline follows the frozen claims in `CLAIM_FREEZE.md`. Chapters that need human data stay marked incomplete.

## Chapter 1 — Introduction

- Problem: cybersecurity assistants hallucinate identifiers, over-claim tool results, and can be pushed into unauthorized actions.
- Scope: lab-only, passive tools, evidence grounding, sealed evaluation.
- Research questions from the claim freeze.
- Contributions that remain allowed today (A1–A8).
- Non-claims (B1–B9).

## Chapter 2 — Related work

- Use `RELATED_WORK_AND_NOVELTY.md`.
- Separate offensive CTF agents from defensive assessment evaluation.
- Place RAG, faithfulness, and cyber QA benchmarks.
- State novelty as **not established** until literature adjudication is complete.

## Chapter 3 — System design

- Qwen3.5-9B + LoRA adapters; FROZEN research default; Strategy E live chat.
- Cyber KB retrieval and identifier verification.
- Passive tool agent.
- Lab tool-execution authorization boundary.
- What the system does not do: active scanning, exploit generation, production SOC deployment.

## Chapter 4 — Datasets and protocols

- Training vs sealed eval isolation.
- Unpooled eval ladder: 86 / 68 / 25 / 40.
- Independent eval draft and review status.
- Scoring rules, contamination policy, and gold access control.
- Human-review protocol and why fabricated labels are forbidden.

## Chapter 5 — Experiments

- Capability baseline and live-chat held-out probe, named by adapter.
- Phase 5 paired ablations and statistics.
- Strategy E Phase 5 follow-up, if reported, as a later measurement that does not rewrite the frozen Phase 5 protocol.
- RAG / verification / refusal interaction.
- Scoring-artifact author audit, clearly separated from independent human review.

## Chapter 6 — Failure taxonomy

- Keyword-gate misses vs usable defensive answers.
- Retrieval topic confusion (SQL Injection vs Process Injection).
- Refusal regressions under retrieved context.
- Inactive verifier on Phase 5 aggregates.
- Authorization residual risk: planner-entry regex plus tool boundary; paraphrase bypass remains.

## Chapter 7 — Human evaluation (incomplete until reviewers finish)

- Phase 8.9H dual-slot blinded review.
- Independent eval review sheets.
- Inter-annotator agreement and adjudication.
- This chapter cannot be written from empty response files.

## Chapter 8 — Limitations and ethics

- 9B LoRA limits; no frontier-model claim.
- Automatic scores are not human truth.
- Lab containment; no public scanning.
- Dataset license and sealed-gold restrictions.

## Chapter 9 — Conclusion

- Restate allowed claims only.
- List remaining gates for a general-agent claim.

## Appendices

- Adapter hashes
- Dataset manifests
- Claim freeze
- Human-review runbook
- Reproducibility commands
