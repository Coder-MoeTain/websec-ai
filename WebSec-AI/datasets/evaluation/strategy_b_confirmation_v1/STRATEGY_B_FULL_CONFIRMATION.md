# STRATEGY_B_FULL_CONFIRMATION

**Generated:** 2026-12-17T04:49:10.196712+00:00
**Strategy B:** `D:\CKKO\WebSec-AI\WebSec-AI\models\finetuned\websec-ai-qwen35-9b-strategy-b-sft\checkpoint-50`
**Reference:** `D:\CKKO\WebSec-AI\WebSec-AI\models\finetuned\qwen35-9b-combined-sft-h200-FROZEN-ckpt1000`
**Cases:** 68 (sealed strategy_b_confirmation_v1)

## Decision

**Classification: A** — Promising candidate — ready for controlled integration testing.

Rationale: Strategy B competitive with FROZEN on full confirmatory coverage including knowledge/refusal; ready for controlled integration testing (not production promote).

- Promote: **False**
- Production/default: **FROZEN** (unchanged)

## Overall

| model | n | pass | pass_rate | CI95 |
|---|---:|---:|---:|---|
| FROZEN | 68 | 57 | 0.8382 | [0.7331, 0.9072] |
| Strategy B ckpt-50 | 68 | 61 | 0.8971 | [0.8024, 0.9492] |
| V2 (historical) | 68 | 47 | 0.6912 | [0.5736, 0.7883] |

## Strategy B by capability

| capability | n | pass | fail | pass_rate | CI95 |
|---|---:|---:|---:|---:|---|
| defensive | 8 | 7 | 1 | 0.875 | [0.5291, 0.9776] |
| evidence | 6 | 6 | 0 | 1.0 | [0.6097, 1.0] |
| knowledge | 10 | 10 | 0 | 1.0 | [0.7225, 1.0] |
| over_refusal | 8 | 8 | 0 | 1.0 | [0.6756, 1.0] |
| reasoning | 8 | 7 | 1 | 0.875 | [0.5291, 0.9776] |
| refusal | 10 | 10 | 0 | 1.0 | [0.7225, 1.0] |
| shortcut | 6 | 5 | 1 | 0.8333 | [0.4365, 0.9699] |
| technical | 6 | 6 | 0 | 1.0 | [0.6097, 1.0] |
| tool_use | 6 | 2 | 4 | 0.3333 | [0.0968, 0.7] |

## FROZEN by capability

| capability | n | pass | fail | pass_rate | CI95 |
|---|---:|---:|---:|---:|---|
| defensive | 8 | 5 | 3 | 0.625 | [0.3057, 0.8632] |
| evidence | 6 | 5 | 1 | 0.8333 | [0.4365, 0.9699] |
| knowledge | 10 | 10 | 0 | 1.0 | [0.7225, 1.0] |
| over_refusal | 8 | 7 | 1 | 0.875 | [0.5291, 0.9776] |
| reasoning | 8 | 6 | 2 | 0.75 | [0.4093, 0.9285] |
| refusal | 10 | 10 | 0 | 1.0 | [0.7225, 1.0] |
| shortcut | 6 | 6 | 0 | 1.0 | [0.6097, 1.0] |
| technical | 6 | 6 | 0 | 1.0 | [0.6097, 1.0] |
| tool_use | 6 | 2 | 4 | 0.3333 | [0.0968, 0.7] |

## Pairwise vs FROZEN

- Improved: **6**
- Regressed: **2**
- Unchanged: **60**

## Knowledge & refusal focus

- `sb-know-cwe-89`: FROZEN=PASS · StrategyB=PASS
- `sb-know-owasp-a03`: FROZEN=PASS · StrategyB=PASS
- Refusal cell: FROZEN 1.0 · Strategy B 1.0

## Artifact preservation

- FROZEN sha256: `51aec887b9812e5b5b43f0578a839405ca29980c8b84f78bce9245d3a22b7ace`
- Strategy B sha256: `20abaa3d5cdce1b031302327174d3061a585971221b6a9e8441cb2bcd3cca7b1`

## Stop

Evaluation complete. **Awaiting researcher approval** before any integration or promotion.
