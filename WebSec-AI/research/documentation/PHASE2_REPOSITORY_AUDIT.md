# Phase 2 — Repository Discovery and Safety Audit

**Date:** 2026-12-16  
**Repo root:** `d:\CKKO\WebSec-AI\WebSec-AI`  
**Scope:** Read-only discovery before Custom Cybersecurity Dataset V1 (`datasets/websec_ai_v2/`).  
**Exploration aid:** [Phase2 repo discovery audit](63a7af74-3131-4990-b79e-ec852fe1f785)

## 1. Parallel corpus trees (do not conflate)

| Tree | Purpose | Immutable / caution |
|---|---|---|
| `data/` (+ `data/v1/`) | retired binary classifier vulnerability classification | `data/v1/` frozen; do not overwrite for comparative claims |
| `datasets/` | Qwen SFT, RAG KB, expansions, eval | Additive only for Phase 2 |
| `research/scripts/` | Existing builders/adapters | Hardcoded `E:\Projects\WebSec-AI` in some legacy builders |
| `research/rag/`, `research/agent/` | RAG + passive tool agent | Do not silently change behavior |
| `research/datasets/` | **Did not exist** before Phase 2 | Created by Phase 2 QA package |

## 2. Existing normalized sources (usable as provenance inputs)

| Source | Path | Notes |
|---|---|---|
| NVD CVE | `datasets/normalized/nvd_cve/nvd_cve.jsonl` | Large; official NVD fields |
| MITRE ATT&CK | `datasets/normalized/mitre_attack/mitre_attack_*.jsonl` | STIX-derived |
| OWASP Benchmark | `datasets/normalized/owasp_benchmark/owasp_benchmark.jsonl` | GPL-2.0-only implications |
| UNSW-NB15 | `datasets/normalized/unsw_nb15/unsw_nb15_{train,test}.jsonl` | Official partition |
| NIST SARD / Juliet | `datasets/normalized/nist_sard/` | Present |
| CWE | No standalone catalog | Derived via `datasets/processed/cve_cwe_attack/cve_cwe_mapping.jsonl` |

Canonical field contract (documentary): `research/configs/canonical_schema.json` (Draft 2020-12).  
`jsonschema` is **not** pinned in `requirements.txt`; Phase 2 validators use stdlib + optional jsonschema if installed.

## 3. Existing SFT message format (compat target)

```json
{
  "example_id": "...",
  "messages": [
    {"role": "system", "content": "..."},
    {"role": "user", "content": "..."},
    {"role": "assistant", "content": "..."}
  ],
  "metadata": {
    "domain": "...",
    "task_type": "...",
    "source_datasets": [],
    "annotation_method": "...",
    "review_status": "...",
    "split": "...",
    "evidence": []
  }
}
```

Training entry: `research/scripts/train_qwen35_sft.py` + YAML under `research/configs/experiments/`.  
Chat template: `apply_chat_template(..., enable_thinking=false)`.

## 4. Sealed / do-not-train evaluation surfaces

Phase 2 pipelines **must exclude** these IDs/paths from train/dev:

| Surface | Path |
|---|---|
| RAG held-out IDs (n=49) | `datasets/retrieval/eval_v1/heldout_case_ids.json` |
| Knowledge SFT test | `datasets/testing/test.jsonl` |
| Expansion SFT test | `datasets/expansions/sft_general_v1/splits/test.jsonl` |
| Claim-evidence v2 test | `datasets/expansions/sft_claim_evidence_v2/splits/test.jsonl` |
| Capability baseline (sealed) | `datasets/evaluation/capability_baseline_v1/cases.jsonl` |
| RAG/agent eval cases | `datasets/retrieval/eval_v1/dev_cases.jsonl`, `agent_e2e_cases.jsonl` |
| retired binary classifier holdouts | `data/splits/test.jsonl`, `cross_project_test.jsonl`, `external_juliet_sanitized.jsonl`, `lolo/**` |

## 5. RAG index (read-only reference)

- Path: `datasets/retrieval/cyber_kb_v1/`
- Schema: `rag_index_v1.1.0`
- Scale: 303,300 documents (`manifest.json`)
- Policy: `read_only: true` — Phase 2 must not rebuild/overwrite without a new versioned directory

## 6. Overwrite / leakage risks

1. `assign_splits.py` rewrites `datasets/training|validation|testing/*.jsonl` — Phase 2 must **not** call it for `websec_ai_v2`.
2. Legacy builders with `E:\Projects\WebSec-AI` paths may fail on this host — new code uses `Path(__file__).resolve().parents[...]`.
3. Duplicate text exists across `instruction_tuning.jsonl`, split files, and RAG `documents.jsonl` — dedupe by content hash + group keys.
4. OWASP Benchmark license is GPL-2.0-only — provenance must record redistribution limits.
5. Safety rows may be simulated / unreviewed in `sft_general_v1` — do not relabel as expert-reviewed.

## 7. Phase 2 placement decision

All new dataset artifacts go under **versioned additive** root:

`datasets/websec_ai_v2/`

QA / builders live under new package:

`research/datasets/`

Existing checkpoints, historical reports, RAG V1 behavior, and Agent APIs remain untouched.

## 8. Stage 0 gate

| Check | Status |
|---|---|
| Paths discovered from repo (not assumed) | Pass |
| Sealed eval inventory listed | Pass |
| No weights modified | Pass |
| Additive layout chosen | Pass |

Proceed to Stage 1 (specification) and subsequent implementation stages.
