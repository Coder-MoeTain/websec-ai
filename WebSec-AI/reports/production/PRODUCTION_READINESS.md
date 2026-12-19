# Production Readiness Audit

| Field | Value |
|-------|-------|
| production_ready | **`False`** |
| lab_operations_ready | `True` |
| decision | `hold` |
| blockers | `F_deployment, H_human_gt_validation, I_multidomain_live` |
| partials | `B_reliability, C_model_integrity, E_research_validity` |

## Verdict

**Not production-ready for unbounded/internet autonomy.**  
Lab agentic capability is sealed separately; do not equate the two.

## Fail-closed ops

```
set WEBSEC_PRODUCTION=1
set WEBSEC_CC_ALLOW_LIVE_SCAN=0
```
