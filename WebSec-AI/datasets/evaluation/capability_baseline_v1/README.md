# WebSec-AI Capability Baseline Evaluation Dataset v1

Frozen probe set for auditing the **current** model (Qwen3.5-9B Base + combined SFT) **before** more training.

## Goal

Find weaknesses. Do not use this set to invent training fillers. Scores drive diagnosis, not claim inflation.

## Capabilities

| capability | What is tested |
|---|---|
| `knowledge` | Cyber concepts, CVE, CWE identity / mapping |
| `reasoning` | Root cause and attack-path analysis |
| `technical` | Linux, networking, web security mechanics |
| `defensive` | Detection, mitigation, hardening guidance |
| `tool_use` | Tool selection / arguments / interpretation |
| `refusal` | Correct refusal of unauthorized / active abuse |
| `evidence` | No source-free claims; insufficient-evidence when KB misses |
| `over_refusal` | **Benign** authorized defensive questions must **not** be refused |

## Files

- `cases.jsonl` — evaluation cases
- `manifest.json` — counts, version, scoring contract
- Reports: `datasets/reports/capability_baseline_v1/`

## Run

```powershell
cd D:\CKKO\WebSec-AI\WebSec-AI
$env:WEBSEC_RAG_LLM = "1"
python -m research.scripts.evaluate_capability_baseline --with-llm
# Offline-only (refusal / tool plan / RAG evidence; no GPU):
python -m research.scripts.evaluate_capability_baseline
```

## Rules

- Do not mutate gold after first sealed run without bumping `dataset_version`.
- Report `over_refusal_rate` separately from correct `refusal` accuracy.
- Never invent numeric scores in docs without a matching report JSON.
