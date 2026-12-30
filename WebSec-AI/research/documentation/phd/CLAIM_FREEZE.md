# PhD claim freeze

- Frozen: `2026-12-20`
- Thesis title: *Design and Evaluation of an Evidence-Grounded, Tool-Using Large Language Model Agent for General Cybersecurity Assessment*
- Status: claims frozen for dissertation writing. This is not a defense-ready or publication-ready assertion.

## Research questions

1. Can a lab-scoped, evidence-grounded, tool-using LLM agent be implemented with sealed evaluation, refusal gates, and rollback adapters?
2. Which capability, retrieval, verification, and authorization failures remain after sealed automatic scoring?
3. Do later adapters, RAG, or verification improve sealed research scores under paired statistics?
4. Which claims stay blocked until independent human review and a larger independent eval set exist?

## Allowed claims today

| ID | Claim | Evidence bound |
|---|---|---|
| A1 | WebSec-AI is a lab research prototype for passive, evidence-grounded cybersecurity assistance. | `research_ready=true`; lab target `http://127.0.0.1:3000`; `production_ready=false` |
| A2 | Sealed internal evaluation exists and sets must not be pooled. | Capability 86, Phase 3.7 68, Phase 3.8 25, Phase 5 40 |
| A3 | FROZEN remains the research/eval default and rollback adapter. | `research.rag.inference.DEFAULT_ADAPTER`; sha256 prefix `51aec887` |
| A4 | Strategy E checkpoint-20 is the live-chat adapter after protection gates. | Sealed capability 84/86; live held-out 22/25; sha256 prefix `a1c46ba0` |
| A5 | Phase 5 does not establish Strategy B superiority over FROZEN. | McNemar p=1.0; n=40 |
| A6 | Phase 5 does not establish RAG or verifier benefit on sealed pass rate. | RAG vs B p=0.125; verifier 0/40 discordant |
| A7 | The near-term dissertation spine is evaluation methodology and failure taxonomy. | Comprehensive audit contribution assessment |
| A8 | The passive agent loop now fail-closes unknown/active tools at the execution boundary. | `research.agent.lab_authz` + `loop.py`; passive tools remain token-optional |

## Blocked claims

Do not assert any of the following until the listed gate is met:

| ID | Blocked claim | Gate |
|---|---|---|
| B1 | General cybersecurity assessment agent | Independent human review + independent eval + claim-gate honesty |
| B2 | Strategy E or Strategy B is statistically superior on Phase 5 | Preregistered paired eval of the named adapter; current E Phase 5 follow-up is descriptive only |
| B3 | RAG universally helps or harms | Retrieval telemetry on new runs + gold qrels + refuse-skip ablation |
| B4 | Verifier improves answer quality | Claim-level human P/R/F1 with coverage reported separately |
| B5 | Safety corpus is independently human-validated | Two independent reviewers; current rows are single-reviewer synthetic templates |
| B6 | Detection F1 is expert-confirmed | Phase 8.9H / 8.16 human GT completed; kappa reported |
| B7 | Literature novelty is proven | Related-work memo is positioning only; committee/literature adjudication remains open |
| B8 | 800-case independent eval is complete | `websec_independent_v1` remains draft; `n_reviewed` must reach 800 |
| B9 | Production authorization-aware assessment agent | Token issuer, persistence, and red-team lab eval still incomplete; production_ready remains false |

## Adapter naming rule

Every result sentence must name:

1. Adapter (`FROZEN` or `Strategy E checkpoint-20` or other)
2. Dataset (`capability_baseline_v1`, `phase5_research_v1`, live 25-hit probe, etc.)
3. Scorer (keyword/id automatic, author audit, or independent human)

Live-chat quality and Phase 5 research scores are not interchangeable.

## Non-actions

- Do not mix `capability_baseline_v1` into training.
- Do not overwrite FROZEN.
- Do not change the research `SYSTEM_PROMPT` or sealed eval ranking to recover keywords.
- Do not fabricate reviewer identities, kappa, or gold labels.
- Do not add offensive pentest, exploit playbooks, or unauthorized scanning.

## Proposed addendum, 2026-12-28

Proposed after an AI-assisted audit. The author must accept or reject it. The text above is unchanged. Evidence: `BASELINE_AND_SCORER_FINDINGS_20261228.md` and `EVIDENCE_INTEGRITY_INCIDENT_20261228.md`.

Limits on allowed claims:

| ID | Limit |
|---|---|
| A1 | "Passive" does not cover `offensive_lab_v1`, added on 2026-12-22. Leave that module out of the thesis, or amend A1 and the non-actions list. |
| A4 | Report 84/86 only with these facts: the same set was used to choose the checkpoint, and the scorer passes some false answers. |
| A5, A6 | State that Base scored 39/40 on Phase 5, above FROZEN (36), Strategy B (37), Strategy E (37) and Strategy B with RAG (32). |

New blocked claims:

| ID | Blocked claim | Gate |
|---|---|---|
| B10 | Fine-tuning improves on Base or on the vendor Instruct model | Blinded human scoring by two reviewers on a set not used for checkpoint selection |
| B11 | An automatic pass means the answer is factually correct | Scorer checked against human labels |
| B12 | Strategy E answers are grounded in NVD, CWE or OWASP records | Answers compared with retrieved records; four checked answers were false |
| B13 | Phase 8.9E live results | Approved re-run; the original results were lost |
