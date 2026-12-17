# Threat Intelligence Incremental RAG (Task 6.36) — Research Only

Prototype for continuously updated, evidence-grounded vulnerability retrieval **without** retraining the FROZEN LLM.

## Hard rules

- Does **not** write to `datasets/retrieval/cyber_kb_v1`
- Does **not** modify FROZEN weights / LoRA / Strategy B
- Does **not** change default agent tools
- Live network ingest is **off** unless explicitly requested
- External feeds are **not** auto-validated truth

## Quick start (fixtures)

```bash
python -m research.threat_intel_incremental_v1 reports
pytest tests/test_task_6_36_threat_intel.py -q
```

## API (research)

Mounted at `/api/threat-intel/*` — ingest requires evaluate capability; not used by default agent.
