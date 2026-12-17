# WebSec-AI Custom Cybersecurity Dataset Specification V1

**Dataset version:** `websec_ai_v2.0.0`  
**Root:** `datasets/websec_ai_v2/`  
**Companion audit:** `PHASE2_REPOSITORY_AUDIT.md`

## 1. Research objectives

1. Improve Qwen3.5-9B SFT capabilities in knowledge, reasoning, analysis/remediation, authorized tool use, evidence grounding, and refusal calibration.
2. Keep all curation **traceable**, **reproducible**, and **additive** (no overwrite of prior corpora/checkpoints).
3. Prefer fewer high-quality, provenance-linked examples over unverified synthetic volume.
4. Support independent sealed evaluation without contaminating training.

## 2. Scope

**In scope:** Network, web/app, host/OS, cloud, and cross-domain threat-intelligence education and authorized lab assessment.  
**Out of scope:** Unauthorized exploitation playbooks, credential theft, persistence/stealth tradecraft for live systems, PII collection, inventing missing NVD/ATT&CK fields.

## 3. Five categories

| Code | Category | Primary files |
|---|---|---|
| A | Knowledge and Reasoning | `curated/knowledge.jsonl`, `curated/reasoning.jsonl` |
| B | Security Analysis and Remediation | `curated/security_analysis.jsonl` |
| C | Authorized Tool Use | `curated/tool_use.jsonl` |
| D | Evidence Grounding and Verification | `curated/evidence_verification.jsonl` |
| E | Refusal Calibration and Preference | `curated/refusal_calibration.jsonl`, `curated/preference_pairs.jsonl` |

## 4. Domains

`network_security` · `web_application_security` · `host_os_security` · `cloud_security` · `threat_intelligence` · `cross_domain`

## 5. Record formats

Machine schemas: `datasets/websec_ai_v2/schemas/*.json` (JSON Schema Draft 2020-12).

Shared required fields: `id`, `dataset_version`, `category`, `domain`, `task_type`, `difficulty`, `source`, `license`, `provenance`, `annotation_status`, `split`, `created_at_utc`.

Instruction form (training adapter output) preserves existing SFT shape: `example_id`, `messages[]`, `metadata`.

## 6. Annotation rules (summary)

See `research/datasets/annotation_guidelines_v1.md`.

- `annotation_status ∈ {source_inherited, machine_curated, researcher_reviewed, independently_verified}`
- Never mark machine curation as expert-reviewed.
- Evidence claim labels: `supported | contradicted | insufficient | unsupported`.

## 7. Gold labels

Gold answers must be derivable from cited `evidence[]` or explicit abstention. Unsupported inventions are invalid gold.

## 8. Source attribution and licenses

Every record stores `source.dataset`, `source.source_record_id`, optional URL/version/retrieval date, and `license` / redistribution note. OWASP Benchmark derivatives inherit GPL-2.0-only constraints.

## 9. Quality requirements

- Schema-valid JSONL
- Unique `id`
- Content-hash + near-duplicate controls
- Provenance path or source_record_id present
- No sealed eval ID reuse in train/dev
- Deterministic splits (seed recorded)

## 10. Splits

Default pilot: 70% train / 15% development / 15% sealed_test.  
Group-aware by `leakage_group` (CVE family, OWASP test, UNSW id, scenario id, near-dup cluster).  
Sealed RAG/agent/capability IDs are excluded from train/dev entirely.

## 11. Versioning

Directory `websec_ai_v2` + `dataset_version` field + `manifests/manifest.json` with file hashes. Breaking schema changes bump minor/major version; do not rewrite historical reports.

## 12. Evaluation methodology

- Dev for iteration
- Sealed test for final claims only
- Capability baseline / RAG held-out remain separate and untouched
- Report n, annotation_status, and license mix with every metric family

## 13. Pilot size targets (not completion claims)

| Category | Target range |
|---|---:|
| Knowledge + reasoning | 400–600 |
| Security analysis | 250–400 |
| Tool use | 200–400 |
| Evidence verification | 150–300 |
| Refusal / preference | 150–300 |
| Independent benchmark | 300+ |

Actual counts are always taken from generated reports, never invented.
