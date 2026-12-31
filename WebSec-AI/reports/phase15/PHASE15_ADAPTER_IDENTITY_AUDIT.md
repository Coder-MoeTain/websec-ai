# Phase 15 adapter identity audit

## Verdict

Adapter identity verified: `true`.

Runtime diagnostic imported `research.rag.inference` and called `resolve_adapter()` without loading weights. `load_model()` was not called.

## Mapping

| Use | Selector | Expected hash prefix | Observed |
| --- | --- | --- | --- |
| Default RAG / research eval | `DEFAULT_ADAPTER` → FROZEN ckpt-1000 | `51aec887` | `51aec887` |
| Live chat | `CHAT_ADAPTER` → Strategy E checkpoint-20 | `a1c46ba0` | `a1c46ba0` |
| Experimental | v4 checkpoint-444 | `3da934ce` | `3da934ce` |

`verify_frozen_adapter()`: `True`  
`verify_chat_adapter()`: `True`

## Collision risks

- `models/finetuned/websec-ai-qwen35-9b-strategy-e-sft/adapter_model.safetensors` hash `0f1627d70c7648d775b61fa5138056b466bb7e259b362826e668773a2a5e5df8` differs from checkpoint-20.
- `models/finetuned/qwen35-9b-source-grounded-v4-sft/adapter_model.safetensors` hash `7bc4438c5526cf659c8799455d15adaaec31f45dbdf8e234799d3c56461de06a` differs from checkpoint-444.
- v4 checkpoint-592 hash `7bc4438c5526cf659c8799455d15adaaec31f45dbdf8e234799d3c56461de06a` is a later save, not the locked choice.

Any future run must pass the explicit checkpoint directory. Root adapter files must not be treated as the named experimental arms.
