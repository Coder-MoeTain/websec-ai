# WebSec-AI Custom Cybersecurity Dataset V1 (`websec_ai_v2`)

Additive, versioned corpus. Does **not** overwrite `datasets/training`, RAG index, checkpoints, or historical reports.

## Quick start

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

## Layout

- `schemas/` — JSON Schema Draft 2020-12
- `raw/*/SOURCE_POINTER.json` — pointers to existing normalized sources (no giant copies)
- `curated/*.jsonl` — category files
- `splits/` — train / development / sealed_test (+ `sft_messages/` adapter output)
- `benchmark/` — dev + sealed_test copies
- `manifests/`, `reports/` — hashes, audits, statistics

## Docs

- `research/documentation/PHASE2_REPOSITORY_AUDIT.md`
- `research/documentation/WEBSEC_AI_DATASET_SPEC_V1.md`
- `research/datasets/annotation_guidelines_v1.md`
- `research/documentation/PHASE2_TRAINING_READINESS.md`
- `research/documentation/PHASE2_IMPLEMENTATION_REPORT.md`
