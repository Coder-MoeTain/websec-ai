# Threat Model — WebSec-AI Research Console

## Assets

- Fine-tuned checkpoint weights
- Dataset splits and manifests
- Training/evaluation compute
- Experiment archives and logs
- API bearer tokens

## Trust boundaries

1. Browser/UI → FastAPI (`/api`, `/health`)
2. FastAPI → local filesystem (`reports/`, `models/`, `data/`)
3. FastAPI → subprocess training/evaluation jobs
4. Operator environment variables → auth configuration

## Adversaries

- Unauthenticated network client (if mis-bound)
- Authenticated low-privilege user (viewer/analyst)
- Malicious source pasted into Detect
- Compromised checkpoint file on disk

## Mitigations in this loop

- Default bind `127.0.0.1`; public bind requires explicit flag + configured tokens
- Bearer/session auth with RBAC
- Body size limits and rate limits
- Detect does not execute code or fetch URLs
- Checkpoint verification before Detect inference
- Sanitized client errors for inference failures

## Out of scope (documented NOT_IMPLEMENTED)

- OIDC/MFA
- Multi-node rate-limit coordination
- Full WAF / reverse-proxy hardening (documented in deployment guide)
