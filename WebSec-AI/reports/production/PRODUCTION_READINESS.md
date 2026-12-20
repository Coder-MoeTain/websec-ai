# Production Readiness Audit

| Field | Value |
|-------|-------|
| production_ready | **`False`** |
| lab_operations_ready | `True` |
| decision | `hold` |
| blockers | `H_human_gt_validation, I_multidomain_live` |
| partials | `B_reliability, C_model_integrity, E_research_validity, F_deployment` |

## Verdict

Lab operations can run with fail-closed defaults. Unbounded or internet production autonomy is not claimed.

`production_ready` stays false while independent human ground truth and multi-domain LIVE remain blocked, and while reliability, model packaging, research validity, and deployment verification remain partial.

## Staged hardening completed in this pass

1. Production flags unified: `WEBSEC_ENV=production|prod` and `WEBSEC_PRODUCTION=1` both enter production mode.
2. Production startup refuses to bind without `WEBSEC_API_TOKEN(S)`.
3. Console auth sessions persist when production mode or `WEBSEC_PERSIST_SESSIONS=1` is set.
4. `/health/ready` returns HTTP 503 when not ready. Production readiness requires configured auth.
5. Docker image now copies `research/`, Command Center HTML, and writable dataset directories.
6. CPU image `websec-ai-console:local` built. Production container became healthy; unauthenticated API returned 401; live gates stayed closed; non-lab session target was rejected.
7. Live scanners and offensive-adjacent tools are hard-scoped to `http://127.0.0.1:3000`. See `LAB_CONTAINMENT.md`.

## Fail-closed ops

```
set WEBSEC_ENV=production
set WEBSEC_PRODUCTION=1
set WEBSEC_REQUIRE_AUTH=1
set WEBSEC_OPEN_ACCESS=0
set WEBSEC_CC_ALLOW_LIVE_SCAN=0
set WEBSEC_CC_ALLOW_LIVE_INFER=0
```

Lab scanner work, when intentionally enabled, still requires a session-bound authorization and the designated lab target.
