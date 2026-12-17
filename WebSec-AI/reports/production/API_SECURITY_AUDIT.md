# API security audit

Audited: 2026-12-09. Endpoint authorization was executed with the test tokens in `tests/test_security_remediation.py` and `tests/test_api_security.py`. The 2026-11-30 copy is historical.

## Authentication

Callers present `Authorization: Bearer <token>` or the `websec_session` cookie. The cookie value is a random session id. It is not the API token. Roles are viewer, analyst, researcher, and admin.

Unauthenticated routes: `GET /`, `GET /static/*`, `GET /api/auth/status`, `POST /api/auth/session`, and the four `/health/*` routes.

## Authorization executed

| Route | Anonymous | Viewer | Analyst | Researcher | Admin |
| --- | --- | --- | --- | --- | --- |
| `POST /api/train/stop` | 401 | 403 | 403 | 403 | allowed |
| `POST /api/detect` | 401 | 403 | allowed | allowed | allowed |
| `GET /api/experiments/export` | 401 | 403 | 403 | 403 | 200 |
| `GET /api/train/status` | 401 | 200 | 200 | 200 | 200 |

The suite also covers the remaining read, evaluate, and train routes through the same dependency helpers. A mocked detect success still goes through the threshold resolver; the live detect path was executed separately.

## Response and transport checks

- Streaming over-limit bodies return 413.
- Distinct full-token HMACs are rate-limited separately.
- `GET /api/status` contains no drive-letter or UNC path.
- `X-Request-ID` is echoed only when it matches `^[A-Za-z0-9_-]{8,64}$`.
- A forced 500 on `/api/status` returned `internal_error` and a request id. The response did not contain the raised path or token.
- Production cookie flags were observed as Secure, HttpOnly, and SameSite=strict.

## Browser session

On `http://127.0.0.1:8777` the console accepted the loopback token, loaded dataset counts from the real reports, classified a pasted snippet with the fine-tuned checkpoint, toggled the theme, and logged out. `localStorage` did not contain `websec_api_token`. The server log recorded `POST /api/auth/session` 200, `POST /api/detect` 200, and `POST /api/auth/logout` 200.
