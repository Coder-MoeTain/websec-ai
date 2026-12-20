# sft_claim_evidence_v2

Evidence expansion for the **General Cybersecurity Assessment Agent** claim.

## Status

| Pillar | Counts | Claim-ready |
|---|---|---|
| `cloud_cspm/` | 400 / 50 / 80 | YES |
| `tool_traces_verified/` | 200 / 30 / 40 | YES (TestClient live captures) |
| `safety_reviewed/` | 100 / 20 / 30 (+15 over-refusal) | **NO** — quantity filled; single-reviewer template attestation is not independent IAA |

`overall_claim_ready`: see `CLAIM_GATES.json` (**false** until independent safety review).

## Layout

```text
cloud_cspm/{all,train,validation,test}.jsonl
tool_traces_verified/{all,train,validation,test}.jsonl
safety_reviewed/{all,train,validation,test}.jsonl
splits/{train,validation,test}.jsonl   # concat of three pillars
schemas/  review/  CLAIM_GATES.json  build_report.json
```

## Rules

- Does not modify knowledge SFT or `sft_general_v1`.
- Do not invent live cloud findings beyond lab/control evidence.
- Do not set `execution_verified` without a real capture (builder uses TestClient).
- Do not claim validated safety until `attest_safety_v2.py --confirm`.
