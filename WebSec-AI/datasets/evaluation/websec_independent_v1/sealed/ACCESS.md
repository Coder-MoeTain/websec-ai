# Sealed Evaluation Access

`websec_independent_v1` sealed gold answers live under `sealed/gold/`.

## Rules

- Training pipelines **must not** load this directory.
- Use `research.datasets.answer_quality_v3.sealed_access` with an explicit audit reason.
- Do not paste sealed gold into training reports, manifests shown to trainers, or model prompts.
- Development cases under `development/` may include non-sealed references for tuning only.

Access is audited to `datasets/evaluation/websec_independent_v1/reports/sealed_access_audit.jsonl`.
