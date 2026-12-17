# API Security Audit

**Date:** 2026-11-30  
**Auth model:** Bearer token + optional `websec_session` cookie (plan choice 2B)

## Controls implemented

| Control | Status |
| --- | --- |
| Authentication | IMPLEMENTED_AND_TESTED — `WEBSEC_API_TOKEN(S)` |
| RBAC | IMPLEMENTED_AND_TESTED — viewer/analyst/researcher/admin |
| Request size limit | IMPLEMENTED_AND_TESTED — `WEBSEC_MAX_BODY_BYTES` |
| Rate limiting | IMPLEMENTED_AND_TESTED — in-memory token bucket |
| Security headers | IMPLEMENTED_AND_TESTED |
| CORS allowlist | IMPLEMENTED — empty default (same-origin only) |
| Public bind guard | IMPLEMENTED_AND_TESTED |
| Health endpoints (unauthenticated) | IMPLEMENTED |
| Stack-trace suppression on Detect | IMPLEMENTED |

## Capability matrix

| Capability | viewer | analyst | researcher | admin |
| --- | --- | --- | --- | --- |
| read | yes | yes | yes | yes |
| detect | | yes | yes | yes |
| evaluate | | | yes | yes |
| train | | | | yes |
| export | | | | yes |

## Residual risks

- In-memory rate limits do not synchronize across multiple workers.
- Legacy checkpoint pickle loads remain a trust-boundary issue (CKPT-002).
- MFA/OIDC not in scope for this loop.
