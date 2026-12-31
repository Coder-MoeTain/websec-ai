# Phase 15 locked model comparison protocol

Locked at `2026-12-30T08:46:23.927382+00:00` before any new model run. This phase did **not** execute new GPU comparisons.

## Arms

| Arm | Weights | Adapter path |
| --- | --- | --- |
| Base | `models/qwen35/Qwen3.5-9B-Base` | none |
| Instruct | `models/qwen35/Qwen3.5-9B` | none |
| FROZEN | Base + FROZEN | `models/finetuned/qwen35-9b-combined-sft-h200-FROZEN-ckpt1000` |
| Strategy E | Base + checkpoint-20 | `models/finetuned/websec-ai-qwen35-9b-strategy-e-sft/checkpoint-20` |
| v4 | Base + checkpoint-444 | `models/finetuned/qwen35-9b-source-grounded-v4-sft/checkpoint-444` |

Do not load root `adapter_model.safetensors` for Strategy E or v4.

## Shared settings for every applicable arm

- Identical inputs and case order
- Greedy decoding, thinking off
- Same system prompt within a track
- Same retrieval index and top-k when RAG is enabled
- Same tool allowlist and lab target `http://127.0.0.1:3000`
- Same output token budget within a track
- Checkpoint selection must not use the final evaluation set

## Tracks (do not mix)

**A. Model-only.** Question → model. No RAG, no tools, no verifier.  
**B. RAG contribution.** Same model, RAG off vs RAG on.  
**C. Agent/tool contribution.** Same model, tools off vs recorded/passive tools.  
**D. Evidence verifier contribution.** Same answers, verifier off vs on.  
**E. Full system.** Agent + retrieval + tools + verifier + human confirm.

Historical unpaired scores from different dates, prompts, or scorers must not be pooled with a new run.

## Planned primary comparisons

On a human-labelled set not used for checkpoint selection:

1. Base vs FROZEN
2. Base vs Instruct
3. Base vs Strategy E checkpoint-20
4. Base vs v4 checkpoint-444
5. Instruct vs each fine-tune

Report McNemar, bootstrap CI, Holm correction, effect size, and per-domain / per-capability tables.

## Current execution status

`model_comparison_completed = false`

Existing automatic scores may be cited only as historical automatic measurements. They are not a completed Phase 15 comparison.
