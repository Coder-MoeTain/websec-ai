# RAG + Evidence Verification V1 — Architecture

## Goal

Ground Qwen3.5-9B SFT answers in **read-only** retrieved evidence for CVE, CWE, MITRE ATT&CK, OWASP Benchmark, and UNSW-NB15 identifiers, then **deterministically verify** claims. The trained model, checkpoints, training datasets, and historical experiment reports are not modified.

## Components

| Module | Role |
|---|---|
| `research/rag/build_index.py` | Build documents, ID index, UNSW sidecar, TF-IDF |
| `research/rag/retrieve.py` | Exact ID → keyword → TF-IDF; metadata source filters |
| `research/rag/verify.py` | Claim extraction + authority checks + conflict detection |
| `research/rag/prompting.py` | Evidence-grounded prompts; facts vs reasoning rules |
| `research/rag/pipeline.py` | Orchestrates retrieve → answer → verify → `RagResponse` |
| `research/rag/schemas.py` | Typed Pydantic response contract |
| `research/rag/inference.py` | Optional lazy Qwen base/SFT generation (`WEBSEC_RAG_LLM=1`) |
| `research/rag/events.py` | Append-only retrieval/verification event log |
| `src/web/rag_api.py` | `/api/rag/*` endpoints (additive; existing routes unchanged) |
| `research/rag/evaluate_rag_v1.py` | Dev offline suite + sealed held-out + optional A/B/C/D |

## Data sources (inspected)

| Source | Path | Stable IDs | In index |
|---|---|---|---|
| NVD CVE | `datasets/normalized/nvd_cve/nvd_cve.jsonl` | `CVE-YYYY-NNNN` / `source.source_record_id` | Yes |
| MITRE ATT&CK | `datasets/normalized/mitre_attack/mitre_attack_all.jsonl` | External IDs `T####` / `T####.###` (attack-pattern) | Yes |
| OWASP Benchmark | `datasets/normalized/owasp_benchmark/owasp_benchmark.jsonl` | `BenchmarkTest#####` | Yes |
| UNSW-NB15 | `datasets/normalized/unsw_nb15/unsw_nb15_{train,test}.jsonl` | official row `id` / `source_record_id` | Yes (category docs + exact-ID sidecar) |
| CWE | **No standalone normalized CWE catalog** | Derived from `datasets/processed/cve_cwe_attack/cve_cwe_mapping.jsonl` | Yes (unique `CWE-*` only) |

Missing/incomplete: standalone MITRE CWE XML catalog is not present; CWE docs are mapping-derived and must not be presented as a full CWE dictionary.

## Retrieval policy

1. Extract identifiers (CVE/CWE/ATT&CK/OWASP/UNSW).
2. **Exact ID lookup first** (authoritative source preferred; CWE queries prefer `source=cwe` over CVE spill).
3. Keyword fill for non-ID queries / remaining slots.
4. TF-IDF semantic fill (lexical vectors; V1 does not require dense embeddings).
5. Optional `sources=[...]` metadata filter.
6. Preserve `source`, `source_record_id`, path/authority, labels, and `match` method on every hit.

## Verification policy

- Extract claimed CVE/CWE/technique/OWASP/UNSW labels from the completion.
- Compare against retrieved authority fields.
- Detect **conflicting** authoritative values across retrieved records.
- Mark missing requested IDs as **insufficient_evidence**.
- Never invent records when retrieval misses.

## Response schema (`rag_v1.0.0`)

`answer`, `evidence`, `source_references`, `verification_status`, `confidence_basis`, `uncertainty`, `retrieval_metadata` (+ `verification_details`, `facts_vs_reasoning`, `safety`).

## API (read-only)

- `GET /api/rag/status`
- `POST /api/rag/retrieve`
- `POST /api/rag/verify`
- `POST /api/rag/query` (`generate` requires `WEBSEC_RAG_LLM=1`)

Safety defaults: read-only retrieval, no shell execution, no scanning, input length limits, event logging under `logs/rag_v1_events.jsonl`.

## Evaluation

- **Dev** (`datasets/retrieval/eval_v1/dev_cases.jsonl`): exact lookups, unsupported IDs, incomplete evidence, conflicts, hallucination guards. Safe for iteration.
- **Held-out** (`heldout_case_ids.json`): sealed example IDs from existing test splits — not for prompt tuning.
- **A/B/C/D** (optional GPU): Base / SFT / SFT+RAG / SFT+RAG+Verification.

## Index artifacts

`datasets/retrieval/cyber_kb_v1/`

- `documents.jsonl`
- `id_index.json`
- `unsw_id_index.json`
- `tfidf.pkl`
- `manifest.json`
