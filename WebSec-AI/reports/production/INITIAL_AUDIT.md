# WebSec-AI — Initial Production Audit

**Audited at:** 2026-11-30T15:47:00Z  
**Branch intent:** `production-readiness`  
**Backup:** `E:\Projects\WebSec-AI-backups\20261130T1547Z`  
**Scope lock:** Full Phase 0–18 (1B) with bearer-token auth (2B)  
**Honesty rule:** Engineering test success ≠ research validity.

## Executive baseline

WebSec-AI is a research FastAPI console plus retired binary classifier binary classifier for vulnerable vs secure source. It is **not** production-ready: the API is a public control plane, checkpoint trust is shallow, Juliet raw-vs-sanitized lineage is stale after sanitizer repairs, and deployment/auth/observability artifacts are missing.

## Architecture snapshot

| Layer | Path | Role |
| --- | --- | --- |
| Dataset | `src/dataset/`, `src/dataset/sources/`, `quality/`, `splitting/`, `taxonomy/` | Collect, validate, split, Juliet sanitize |
| Model | `src/model/`, `src/training/` | retired binary classifier classifier, train, evaluate, threshold |
| Evaluation | `src/evaluation/`, `src/reporting/` | Protocols, Juliet benchmark, audits |
| Web | `src/web/` | FastAPI console + jobs (file-backed) |
| Packaging | `src/packaging/` | Checkpoint export manifests |
| Config | `config/`, `configs/` | Train/model/dataset experiment YAMLs |

## APIs (unauthenticated today)

All under `/api` via `src/web/api.py`: status, dataset summary, train start/stop/status/progress/history/events/logs/checkpoints, experiments, evaluate run/stop/status/logs/latest/history/threshold, experiments export, detect checkpoint, detect.

## Artifacts observed

| Artifact | Present | SHA-256 (prefix) | Notes |
| --- | --- | --- | --- |
| `models/finetuned/_retired_codebert_vuln/best.pt` | Yes | `dbdb28ee…` | Legacy `torch.load` pickle |
| `data/splits/external_juliet.jsonl` | Yes | `93a3b885…` | Raw Juliet (preserved) |
| `data/splits/external_juliet_sanitized.jsonl` | Yes | `5157add8…` | Post brace/import repair |
| `reports/evaluation/juliet_raw_vs_sanitized.json` | Yes | san claim `bfa51618…` | **STALE** vs current sanitized |
| `reports/selected_threshold.json` | Yes | — | Validation-selected 0.35 |
| Project Dockerfile/compose | No | — | Missing |
| Auth / RBAC | No | — | Missing |

## Confirmed strengths

- Validation-only threshold calibration policy (Juliet not used for tuning).
- Juliet sanitizer + raw-vs-sanitized evaluation harness exists.
- Progress writes retry Windows `WinError 5`.
- Dataset integrity / provenance reporting exists (research-grade).
- README already discloses LOLO vs language-slice and provenance caveats.

## Critical gaps (summary)

See `KNOWN_ISSUES.json` for IDs. Highest severity:

1. No authentication or authorization on train/eval/detect.
2. No rate limits, CORS allowlist, security headers, request size enforcement.
3. Checkpoint verification incomplete; unsafe pickle load everywhere.
4. Juliet comparison report not bound to current sanitized dataset hash.
5. No health/ready endpoints suitable for deployment.
6. Detect can diverge from eval if threshold omitted (argmax).
7. No container/deployment profile; localhost-only assumption undocumented as gate.

## Production vs research gates

| Gate | Status at audit |
| --- | --- |
| A Application security | FAIL |
| B Reliability / ops | PARTIAL |
| C Model integrity | PARTIAL |
| D Dataset integrity | PARTIAL |
| E Research validity | PARTIAL (stale Juliet lineage) |
| F Deployment | FAIL |

## Stop rule

Product code changes begin only after this file, `COMPONENT_INVENTORY.json`, and `KNOWN_ISSUES.json` exist.
