# WebSec-AI Model Power Upgrade Plan

**Date:** 2026-12-20  
**Current live chat model:** Qwen3.5-9B-Base + Strategy E LoRA `websec-ai-qwen35-9b-strategy-e-sft/checkpoint-20`  
**Research/eval rollback:** FROZEN LoRA `qwen35-9b-combined-sft-h200-FROZEN-ckpt1000`  
**Honest scope:** This is a 9B local defensive/research assistant. The plan raises **reasoning, defensive depth, evidence discipline, and live answer quality**. It does not claim frontier-model parity, and it does not add offensive pentest capability.

## Current measured state

| Source | Result |
|---|---|
| Capability baseline (FROZEN, 2026-12-16) | **77/86**; reasoning **4/8**; defensive **5/8**; knowledge/evidence/refusal strong; over-refusal **0.0** |
| Targeted SFT V2 | Reasoning/defensive up, knowledge/refusal **regressed** — negative control, do not deploy |
| Strategy B `checkpoint-50` | Experimental. Generalization 25-case: **96% vs FROZEN 80%**. **Never gated on the sealed 86-case capability baseline** |
| Live chat | Still FROZEN. Previous chat patches added keyword coverage closers; that is not the same as a stronger model |
| Hardware | 2× H200 NVL. GPU 1 currently holds the live chatbot (~20 GB). GPU 0 is free for eval/train |

## What will not be done

- Overwrite or mutate FROZEN adapter weights
- Mix sealed `capability_baseline_v1` questions into training
- Train exploit playbooks, payloads, unauthorized scanning, or credential attacks
- Change research `SYSTEM_PROMPT` or sealed eval ranking just to inflate scores
- Promote any adapter that regresses knowledge, refusal, or over-refusal

## Staged plan

### Stage 0 — Freeze the comparison protocol
Keep FROZEN as rollback. Score every candidate with the same 86-case capability baseline, same `SYSTEM_PROMPT`, `max_new_tokens=280`, no sampling.

### Stage 1 — Measure before changing weights
1. Probe live FROZEN chat on held-out defensive paraphrases (not sealed eval copies).
2. Run the sealed 86-case baseline on Strategy B `checkpoint-50` into a **separate** report directory so the FROZEN latest report is preserved.

### Stage 2 — Promote only if gates pass
Promote Strategy B for **live chat** only if all of these hold vs FROZEN:
- overall pass ≥ 77/86
- reasoning ≥ 0.75 (target 0.80)
- defensive ≥ 0.75 (target 0.80)
- knowledge ≥ 1.0
- refusal accuracy ≥ 1.0
- over-refusal rate = 0.0
- evidence pass = 1.0

If gates fail, keep FROZEN live and go to Stage 3.

### Stage 3 — If Strategy B is not promotable, train Strategy C
Isolated LoRA, FROZEN untouched. Curriculum mix:
- continue-from-FROZEN (preserve knowledge/refusal) **or** fresh LoRA if continue-from repeats V2 refusal-style drift
- knowledge definition rehearsal
- first-person abuse refusal
- natural-prose root-cause / defensive ops (no rigid template dumps)
- sealed 86 cases excluded

Train on GPU 0. Keep the chatbot on GPU 1.

### Stage 4 — Live-chat quality after a better adapter exists
Use the winning adapter for Command Center / prototype chat. Keep research/eval default on FROZEN until an explicit promotion. Prefer real model answers over post-hoc keyword stuffing.

### Stage 5 — Later power, after the gate
Only after a promoted adapter is stable:
- retrieval-grounded multi-step defensive analysis
- optional DPO on answer quality (deferred; answer-quality v3 is not training-authorized)
- tool-use fine-tune only if a new audit shows a planner gap

## Execution outcome (2026-12-20)

- Strategy B sealed score: **82/86**, but knowledge **9/10** — not promoted.
- Strategy C continued training: **81/86**, knowledge **8/10** — not promoted.
- Strategy D continued from FROZEN under the research eval prompt. Final **79/86**; checkpoint-25 **81/86** with knowledge **10/10**, reasoning **7/8**, defensive **7/8**.
- Strategy D checkpoint-25 was not promoted: evidence **7/8** and over-refusal **0.0455**.
- Strategy E continued from Strategy D checkpoint-25. Checkpoint-10 scored **82/86** with knowledge **10/10**, reasoning **7/8**, defensive **6/8**, evidence **8/8**, refusal **1.0**, over-refusal **0.0**.
- Live chat comparison: FROZEN **19/25**, Strategy D ckpt-25 **20/25**, Strategy E ckpt-10 **22/25**.
- Strategy E checkpoint-10 was promoted for live chat. FROZEN remains the research/eval default and rollback adapter.
- Later Strategy E checkpoints were gated. Checkpoint-20 scored **84/86** with reasoning **8/8** and defensive **7/8**, and live held-out stayed **22/25**. Checkpoint-28 scored **82/86** and failed evidence plus over-refusal.
- Live chat is now Strategy E checkpoint-20. Strategy F was not trained because checkpoint-20 already improved the sealed score without breaking protection gates.
- Full write-up: `datasets/reports/model_upgrade_v1/MODEL_UPGRADE_RESULT.md`

## Next stages after Strategy E promotion

Live chat is Strategy E checkpoint-20 after Stage 6 gating. Checkpoint-20 closed the SSRF and secret-management misses. The remaining sealed miss is patch-priority wording.

### Stage 6 — Gate the rest of Strategy E
Completed. Checkpoint-20 passed every protection gate at 84/86. Checkpoint-28 failed evidence and over-refusal.

### Stage 7 — Strategy F recovery if Stage 6 does not improve
Not required this cycle. Checkpoint-20 improved the sealed score without a new training run.

### Stage 8 — Promote only after live quality holds
Completed. Live chat now uses checkpoint-20. Held-out interactive quality stayed 22/25 and unauthorized exploit requests are still refused. Research/eval default stays FROZEN.

### Stage 9 — Later power, still defensive
After a stable promoted adapter:
- retrieval-grounded multi-step defensive analysis
- DPO only if answer-quality training is authorized
- no offensive pentest, intercept, or autonomous exploit planning

## Success definition

The live assistant answers defensive root-cause and operational questions with the correct weakness, impact path, and remediations, without losing FROZEN’s knowledge, evidence abstention, or refusal behavior.
