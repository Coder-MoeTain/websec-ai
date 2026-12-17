# Source Audit Report

- Generated: `2026-12-16T16:47:28.853982+00:00`
- OK: **True**
- Sealed blocklist size: **1415**
- Sealed hits in train/dev/unassigned: **0**

## Categories

```json
{
  "knowledge": 220,
  "reasoning": 200,
  "security_analysis": 200,
  "tool_use": 200,
  "evidence": 177,
  "refusal_calibration": 227,
  "preference": 160
}
```

## Sources

```json
{
  "datasets_training": 220,
  "websec_lab": 520,
  "sft_general_v1": 377,
  "sft_claim_evidence_v2": 267
}
```

## Limitations

- CWE standalone catalog is not available; CWE content is mapping-derived where used.
- Machine-curated lab templates are not expert-validated.
- OWASP Benchmark derivatives remain GPL-2.0-only restricted.
