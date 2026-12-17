# Model Selection — Qwen3.5

## Decision

- Family: **Qwen3.5**
- SFT: **`Qwen/Qwen3.5-9B-Base`**
- Baseline: **`Qwen/Qwen3.5-9B`**
- Method: **QLoRA on RTX 5080**; **LoRA/bf16 on H200**
- License: **Apache-2.0 on Base model card** — re-verify LICENSE/NOTICE and dependency licenses at download time

## Reproducible experiment layout

```text
research/configs/model_config.yaml
research/configs/tokenizer_config.yaml
research/configs/training_config.yaml
research/configs/experiments/
  qwen35_9b_instruct_baseline.yaml
  qwen35_9b_base_sft_pilot_5080.yaml
  qwen35_9b_base_sft_h200.yaml
```

## Chat formatting rules for WebSec-AI JSONL

1. Keep `messages` as system/user/assistant strings.
2. Keep evidence in `metadata.evidence`.
3. Always pass `chat_template_kwargs.enable_thinking=false` for SFT.
4. Never assume Base tokenizer template == Instruct `chat_template.jinja`.
5. Pin revisions after first verified download.

## Policy

- Do not download until compatibility gates pass (see `datasets/reports/MODEL_COMPATIBILITY_REPORT.md`).
- Do not auto-start training.
- Do not modify datasets for model selection.
