# Phase 2 — Training Readiness (no training started)

**Date:** 2026-12-16  
**Checkpoint policy:** Do **not** modify `models/finetuned/qwen35-9b-combined-sft-h200-FROZEN-ckpt1000` or base weights.  
**Training policy:** Do **not** start GPU SFT until the researcher explicitly approves.

## Compatible adapter output

| Split | Path | Measured n |
|---|---|---:|
| Train | `datasets/websec_ai_v2/splits/sft_messages/train.sft.jsonl` | 1045 |
| Development | `datasets/websec_ai_v2/splits/sft_messages/development.sft.jsonl` | 171 |
| Sealed test | `datasets/websec_ai_v2/splits/sft_messages/sealed_test.sft.jsonl` | 168 |

Format matches existing Qwen SFT rows: `example_id`, `messages[system/user/assistant]`, `metadata`.

## Existing trainer compatibility checks

| Check | Result |
|---|---|
| Entry script | `research/scripts/train_qwen35_sft.py` |
| Chat template | `tokenizer.apply_chat_template` with `enable_thinking: false` |
| Field | `dataset_text_field: "text"` after template apply |
| Sealed isolation | Adapter metadata preserves `split`; sealed eval IDs excluded from train/dev curation |
| Overwrite risk | New files only under `datasets/websec_ai_v2/` — legacy `datasets/training` untouched |

## Recommended (future) experiment YAML sketch

Create a **new** YAML under `research/configs/experiments/` (do not edit frozen combined H200 config in place), for example:

- `train_sources`: existing combined train **plus** `datasets/websec_ai_v2/splits/sft_messages/train.sft.jsonl` **or** v2-only pilot
- `eval_sources`: `development.sft.jsonl` only (never sealed_test for tuning)
- New `output_dir` under `models/finetuned/` with a fresh name

## Mixture / balance notes (measured)

See `datasets/websec_ai_v2/reports/dataset_statistics.json` for live counts. Pilot is intentionally modest and partially machine-curated.

## Truncation / sequence length

Use the same max sequence length as the chosen experiment YAML. Run a dry tokenization pass before any real train:

```powershell
# Example dry check (researcher-approved later):
# python -m research.scripts.evaluate_qwen35_posttrain --help
```

Do not treat adapter conversion success as proof that a training run will improve capability metrics.

## Gate before training

1. `python -m research.datasets validate` → ok  
2. `python -m research.datasets audit` → ok  
3. `python -m research.datasets split` integrity ok  
4. Researcher reviews annotation honesty + license mix  
5. Explicit approval to launch SFT  

**Status:** Ready for researcher review. **Not** auto-trained.
