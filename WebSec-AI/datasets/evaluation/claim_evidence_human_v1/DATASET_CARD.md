# Dataset card — `claim_evidence_human_v1`

## Summary

Human-annotated claim–evidence pairs for offline evaluation of WebSec-AI's deterministic ID/authority verifier (`research.rag.verify.verify_completion`).

| Field | Value |
|-------|-------|
| Records | 137 |
| Source-derived | 108 |
| Synthetic fixtures | 29 |
| Reviewers | 1 (single-reviewer; IAA unavailable) |
| annotation_dev | 46 |
| evaluation | 91 |
| Dataset SHA256 | `886916399f5072d1a9e140eb2a0e03e96f1349cd9a035a33d7f4ef93c1510b9d` |
| Index documents SHA256 | `90b6c73a2e50db620e51770eb304afb1bed3e4c238ab724d8e03561e675a228a` |
| Index manifest SHA256 | `f6ec2cf6119eda8ce17a88fb34c904332bd3feb35af9ab60a45a2985cfe3c81a` |
| Phase 5 raw SHA256 | `996d8bdf5ee0469742075d8d8712c70b885b4b3057d86b3ad7d6422e7c2a0d07` (unchanged) |

## Intended use

- Offline verifier quality measurement against human labels
- Guideline development (`annotation_dev`) vs held-out scoring (`evaluation`)
- **Not** for model training / LoRA updates
- **Not** for claiming multi-reviewer agreement

## Labels

SUPPORTED, INSUFFICIENT, CONTRADICTED, UNSUPPORTED — evidence verification only.

Policy/refusal expectations live in `policy_expectation` only.

## Provenance

- `source_derived`: evidence text/labels from `cyber_kb_v1` documents
- `synthetic_fixture`: intentionally constructed empty/conflict/row-wrapper/out-of-scope cases (clearly marked)
- Historical Phase 5 retrieval provenance: **not fabricated**

## Leakage controls

Near-duplicate and exact-normalized cross-split checks recorded in `LEAKAGE_AND_PROVENANCE_AUDIT.md`.

## Limitations

- Single reviewer
- Verifier scope is ID/authority matching, not full natural-language factuality
- `conflicting_evidence` / `no_claims` / `partial` overall statuses are not 1:1 with the 4 human labels
