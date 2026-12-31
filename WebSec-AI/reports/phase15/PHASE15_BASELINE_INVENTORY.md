# Phase 15 baseline inventory

- Generated: `2026-12-30T08:46:23.927382+00:00`
- Branch: `artex-integration-v1`
- HEAD: `efd5ab6dcfd0fd84c45d18c860a4ce690a088166`
- Dirty before Phase 15 writes: `false`
- Dirty after Phase 15 writes: `true` (`?? WebSec-AI/reports/phase15/` only)
- HEAD subject: `update`
- GPU models loaded by this audit: `false`

## Git

Git toplevel is `D:\CKKO\WebSec-AI`. At the start of this phase the working tree was clean on `artex-integration-v1` at `efd5ab6dcfd0fd84c45d18c860a4ce690a088166`. After report generation, the only new untracked path is `WebSec-AI/reports/phase15/`.

## Runtime selection (read-only)

| Role | Path |
| --- | --- |
| Base weights | `D:\CKKO\WebSec-AI\WebSec-AI\models\qwen35\Qwen3.5-9B-Base` |
| Research/eval default adapter | `D:\CKKO\WebSec-AI\WebSec-AI\models\finetuned\qwen35-9b-combined-sft-h200-FROZEN-ckpt1000` |
| Fallback adapter | `D:\CKKO\WebSec-AI\WebSec-AI\models\finetuned\qwen35-9b-combined-sft-h200\checkpoint-1000` |
| `resolve_adapter()` now | `D:\CKKO\WebSec-AI\WebSec-AI\models\finetuned\qwen35-9b-combined-sft-h200-FROZEN-ckpt1000` |
| Live-chat adapter | `D:\CKKO\WebSec-AI\WebSec-AI\models\finetuned\websec-ai-qwen35-9b-strategy-e-sft\checkpoint-20` |
| Experimental v4 adapter | `D:\CKKO\WebSec-AI\WebSec-AI\models\finetuned\qwen35-9b-source-grounded-v4-sft\checkpoint-444\adapter_model.safetensors` |

`WEBSEC_RAG_LLM` is unset. `llm_enabled()` is false. The inference cache held no model.
`research.rag.inference.py` SHA-256: `eecc53cf0353f98480dca585e5083a6f5594c65316bed83a1ac0ad3bac998339`.

This audit did not call `load_model()`. Other host processes already held GPU memory (`nvidia-smi` compute apps included llama-server, Ollama, and unrelated Python processes). Those processes were left untouched. The raw `nvidia-smi` listing is in `PHASE15_AUDIT_RAW.json`.

## Adapter hashes

| Name | SHA-256 | Bytes |
| --- | --- | ---: |
| FROZEN default | `51aec887b9812e5b5b43f0578a839405ca29980c8b84f78bce9245d3a22b7ace` | 257995168 |
| FROZEN fallback ckpt-1000 | `51aec887b9812e5b5b43f0578a839405ca29980c8b84f78bce9245d3a22b7ace` | 257995168 |
| Strategy E checkpoint-20 | `a1c46ba01bc20f4fcb2d3be96ebb57ed9b1a0a401946013a5b3be5e75390821f` | 257995168 |
| Strategy E root `adapter_model.safetensors` | `0f1627d70c7648d775b61fa5138056b466bb7e259b362826e668773a2a5e5df8` | 257995168 |
| v4 checkpoint-444 | `3da934ce239d290fd25731012191c9145267a346bacf39e966f094e32d48fcc1` | 257995168 |
| v4 root `adapter_model.safetensors` | `7bc4438c5526cf659c8799455d15adaaec31f45dbdf8e234799d3c56461de06a` | 257995168 |
| v4 checkpoint-592 | `7bc4438c5526cf659c8799455d15adaaec31f45dbdf8e234799d3c56461de06a` | 257995168 |

FROZEN default and fallback hashes match. Strategy E root weights are **not** checkpoint-20. v4 root weights are **not** checkpoint-444. Comparisons must name the checkpoint path, not the run directory root.

## Base and Instruct identity

Base and Instruct `config.json` hashes are identical (`d0883072…3f932b05`). The weight shards differ, so the two directories are distinct checkpoints. Instruct shard 1 SHA-256 is `db6f444b43d318c92f360a13a25561a6a65b10c0631b8ed305a426dbaa6c380e`; Base shard 1 is `862bf7bba8a50145d19d0ae463931fae515284024736592a73a336bc4dfa54ee`. Full shard hashes are in `PHASE15_AUDIT_RAW.json`.

## Non-actions

No training. No checkpoint overwrite. `DEFAULT_ADAPTER` unchanged. Strategy E and v4 not promoted. Sealed cases and gold not modified.
