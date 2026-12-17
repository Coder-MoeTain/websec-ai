# Phase 2 Implementation Report — Custom Cybersecurity Dataset V1

**Date:** 2026-12-16  
**Dataset version:** `websec_ai_v2.0.0`  
**Root:** `datasets/websec_ai_v2/`

## Status summary

| Stage | Status |
|---|---|
| 0 Repository audit | **Completed** |
| 1 Dataset specification | **Completed** |
| 2 Schemas | **Completed** |
| 3 Collection / normalization pointers | **Completed** (pointers to existing normalized sources; no giant re-copy) |
| 4 Curated categories | **Completed** (pilot) |
| 5 Annotation guidelines | **Completed** |
| 6 QA CLIs | **Completed** |
| 7 Deterministic splits + sealed isolation | **Completed** |
| 8 Statistics / manifests / reports | **Completed** |
| 9 Training adapter + readiness | **Completed** (no training run) |
| Expert human validation of all rows | **Not completed** (honest: mostly `source_inherited` / `machine_curated`) |
| Full target ranges for every category | **Partially completed** (see counts) |
| Standalone CWE catalog ingest | **Blocked** (catalog not present; mapping-derived only) |

## Measured record counts

From `datasets/websec_ai_v2/reports/dataset_statistics.json` after the successful pipeline run:

| Category | n | Pilot target |
|---|---:|---|
| knowledge | 220 | part of 400–600 w/ reasoning |
| reasoning | 200 | part of 400–600 |
| security_analysis | 200 | 250–400 (slightly under) |
| tool_use | 200 | 200–400 |
| evidence | 177 | 150–300 |
| refusal_calibration | 227 | 150–300 (w/ preference) |
| preference | 160 | 150–300 (w/ refusal) |
| **Total curated** | **1384** | — |

**Splits:** train **1045** / development **171** / sealed_test **168**

Knowledge+reasoning = **420** (within 400–600). Refusal+preference = **387**.

## Tests executed

```text
pytest tests/test_websec_ai_v2_dataset.py -q
......  (6 passed)
```

Also executed successfully:

- `python -m research.datasets validate` → `ok: true`, `n_invalid_rows: 0`
- `python -m research.datasets split` → `ok: true`, sealed hits in train/dev = 0
- `python -m research.datasets audit` → `ok: true`
- `python -m research.datasets adapt` → SFT message files written

## Reproduction commands

```powershell
cd D:\CKKO\WebSec-AI\WebSec-AI
python -m research.datasets build
python -m research.datasets validate
python -m research.datasets deduplicate
python -m research.datasets split
python -m research.datasets audit
python -m research.datasets stats
python -m research.datasets adapt
pytest tests/test_websec_ai_v2_dataset.py -q
```

## Deliverable index

| Deliverable | Path |
|---|---|
| Repository audit | `research/documentation/PHASE2_REPOSITORY_AUDIT.md` |
| Dataset spec | `research/documentation/WEBSEC_AI_DATASET_SPEC_V1.md` |
| Schemas | `datasets/websec_ai_v2/schemas/*.json` |
| Annotation guidelines | `research/datasets/annotation_guidelines_v1.md` |
| QA package | `research/datasets/` |
| Curated JSONL | `datasets/websec_ai_v2/curated/` |
| Splits / adapter | `datasets/websec_ai_v2/splits/` |
| Reports | `datasets/websec_ai_v2/reports/` |
| Training readiness | `research/documentation/PHASE2_TRAINING_READINESS.md` |
| This report | `research/documentation/PHASE2_IMPLEMENTATION_REPORT.md` |

## Limitations (honest)

1. **Not expert-validated en masse.** Many rows are `machine_curated` or `source_inherited`. Do not claim PhD-grade gold labeling for the full pilot.
2. **Preference/refusal templates** are high-signal policy pairs but partially synthetic; a subset is `researcher_reviewed` via imported `sft_claim_evidence_v2/safety_reviewed`.
3. **Exact duplicate groups** may appear across refusal vs preference pairs that share wording; reported in `deduplication_report.json` (not silently dropped after split labeling).
4. **No standalone CWE XML catalog** in-repo; CWE coverage remains mapping-derived.
5. **OWASP Benchmark** provenance remains GPL-2.0-only restricted where applicable.
6. **Did not start training** and did not modify checkpoints or historical eval reports.
7. **security_analysis** count (200) is slightly below the aspirational 250–400 band.
8. Code quality of successful scripts ≠ dataset scientific quality; capability gains require a future approved SFT + sealed eval.

## Next steps (researcher)

1. Sample-review 50–100 rows per category; promote `annotation_status` where appropriate.
2. Expand security_analysis with more remediation / false-positive cases under license constraints.
3. Optionally add a new experiment YAML mixing v2 SFT messages; keep a fresh output directory.
4. Re-run capability baseline + RAG A/B/C/D after any approved train — never tune on sealed IDs.

## Safety constraints respected

- Existing weights untouched  
- Existing datasets not overwritten  
- Historical reports untouched  
- Sealed held-out / capability / RAG / agent eval IDs excluded from train/dev  
- RAG/Agent runtime behavior unchanged  
- No fabricated evaluation scores  
