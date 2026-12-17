# Security audit

Audited: 2026-12-09. This file replaces the 2026-11-30 security audit for current findings. The previous text is in `reports/production/historical/audit_20261130/SECURITY_AUDIT.md`.

## Result

The P0 and P1 security findings from 2026-11-30 are resolved in the current code and covered by negative tests. The release remains held because the container build was not executed and untested functions remain disclosed.

## Controls verified

- Request bodies are counted while they stream. A declared Content-Length above the limit and a body that exceeds the limit after an understated Content-Length both return 413.
- Rate-limit identities are HMAC-SHA256 of the full bearer token, session cookie, or client address. Tokens that share an eight-character prefix do not share a bucket. Expired buckets are pruned and the identity table is capped at 4096.
- `/api` and `/health` JSON responses redact absolute filesystem paths.
- `/health/live`, `/health/ready`, `/health/model`, and `/health/storage` are unauthenticated and return status codes and booleans. They do not return checkpoint digests, filesystem paths, disk totals, or tracebacks. Ready is false when the splits directory is missing.
- Session cookies are opaque server-side identifiers. They are HttpOnly and SameSite=strict. When `WEBSEC_ENV` is production or prod, Secure is forced on even if `WEBSEC_COOKIE_SECURE=0`. Logout revokes the server record and clears the cookie. The browser does not keep the API token in localStorage.
- Protected routes, including experiment export, train stop, and detect, return 401 without a credential and 403 for a role that lacks the capability.
- CORS drops `*`, whitespace, and non-HTTP origins. In production it also drops non-local `http://` origins.
- `script-src` is `'self'`. Invalid request ids are replaced. Unhandled exceptions return `internal_error` and the request id, without the exception text.
- Public bind of a non-loopback address requires an explicit allow flag and configured authentication.

## Residual security limitations

- Rate-limit buckets and sessions are stored in the process. A second worker would not share them, and a restart drops sessions. See REL-001.
- `style-src` still includes `'unsafe-inline'`. See CSP-001.
- Health endpoints stay unauthenticated by design. Their payloads were reduced; they are still network-reachable.
