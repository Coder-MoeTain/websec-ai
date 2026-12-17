# V12.3 deployment security verification — December 10, 2026

Local acceptance passed on Windows: the real Nginx-to-FastAPI TLS harness
passed, and the focused regression run passed all 52 cases. Actual deployment
verification is **blocked**, not failed or passed. The local results do not
clear the deployment security gate.

Machine-readable evidence: [deployment_verification.json](../reports/v12_3/deployment_verification.json).
These are new results against the current working tree, not results carried
forward from the [V12.2 TLS report](V12.2-TLS.md) or
[V12.2 security report](V12.2-RECOVERY-SECURITY.md).

## Phase 1 — live isolated TLS ingress: passed

Windows host, Python 3.12.10, cryptography 49.0.0, Docker Desktop Linux
Engine 29.1.2 (`desktop-linux`), Nginx 1.27.5. The harness used the two
cached images without pulling and staged the checkout's `src/` into the app
container. Only the Nginx binary was used from the Nginx-derived image; its
entrypoint, site, and configuration were not used.

FastAPI ran in production mode under Uvicorn. The app container had no
network; Nginx shared its namespace, where the test client confirmed `lo`
was the only interface. No ports were published, and both listeners bound
loopback. The app used a read-only root filesystem, a temporary workspace
and database, and a generated test-only analyst token. The disposable
containers and TLS/source staging were removed. The harness sent only fixed
WebSec-AI requests within that namespace; it sent no target traffic or scans.

- A client without the test CA got `CERTIFICATE_VERIFY_FAILED`; the client
  trusting the test CA negotiated TLS 1.3. A route-slash redirect returned
  `307` with the original HTTPS scheme, IP address, and ingress port. This
  redirect did not exercise an HTTP-to-HTTPS upgrade.
- Anonymous assessment listing returned `401`. Analyst login returned
  `200` and a host-only cookie with `Secure`, `HttpOnly`, `SameSite=strict`,
  `Path=/`, and `Max-Age=43200`. The next cookie-only assessment read
  returned `200`. The client withheld the Secure cookie on the plaintext
  loopback upstream request, which returned `401`.
- Logout returned `200` and cleared the cookie (`Max-Age=0`). Both a later
  anonymous read and an explicit resend of the revoked cookie returned `401`.
- A focused extension to the existing harness checked app headers through
  Nginx on the same `401`, `307`, and `200` responses: `nosniff`, frame
  denial, no-referrer, no-store, disabled geolocation/microphone/camera,
  CSP directives for same-origin scripts and no framing or objects, and a
  generated request ID. It did not add requests or remove prior assertions.

## Phase 2 — Windows API security and path regression: passed

The focused selection passed **52 of 52** cases (no failures or skips,
43.79 seconds). Pytest reported one Starlette TestClient deprecation warning.
API calls used an in-process client, synthetic credentials/evidence and
disposable test state; the path checks also used offline filesystem fixtures.

- **Authentication and RBAC:** Anonymous assessment access was denied
  (`401`); viewer access was forbidden (`403`); analyst could list/read/download;
  researcher could also submit/cancel; only admin could read audit. The
  protected API returned `503` without credentials in production mode.
  Bind-policy and developer open-access tests checked the local configuration
  branches, not a deployed listener. Roles operate on a shared workspace.
  The console authenticates API tokens and issues session cookies; there
  is no password database or password reset workflow to qualify here.
- **Session expiry and CSRF:** With a test clock, the explicitly presented
  cookie worked at TTL minus one second and was rejected at the 12-hour
  boundary; bearer auth still worked. Cookie-authenticated assessment writes
  required the console marker, and cross-site Fetch Metadata rejections were
  checked on sign-in and assessment submission. The client was not a browser.
- **Rate limits:** With the app cap enabled, distinct bearer buckets, `429`,
  `Retry-After`, and window reset were checked, as was the separate login
  limit keyed by client IP despite different unverified bearer headers.
  Static assets did not consume the API rate limit. The generic API
  limiter's default is off; these are process-local controls.
- **Uploads and redaction:** Invalid JSON, unsupported media type or
  encoding, and streamed over-limit uploads were rejected without job or
  audit side effects. Generic body limits also held with missing or
  understated lengths. The synthetic secret was removed before queue storage
  and absent from published JSON/HTML/Markdown, audit, and worker log output.
  Those outputs did not expose the test bearer credential or idempotency key.
- **Path handling:** Status/health responses and a synthetic internal error
  did not expose tested absolute filesystem paths; invalid request IDs
  were replaced. Offline fixtures excluded an out-of-tree Windows junction
  (and a symbolic link when Windows permitted its creation) and rejected
  SARIF locations outside the source root. These checks are not a guarantee
  that normalized evidence paths or analyst-authored text are anonymous.
- **Secret files and app headers:** Single-token and role-map file changes
  were picked up and invalidated old sessions as applicable. Fingerprint key
  rotation invalidated existing sessions, and conflicting value/file settings
  failed closed without disclosing the tested secret or filename. In-process
  responses verified request-ID handling, `nosniff`, and restrictive script
  CSP; Phase 1 separately verified header delivery through the proxy.

## Phase 3 — actual deployment ingress and security: blocked

No approved WebSec-AI deployment base URL or ingress hostname, test
credentials for the relevant roles, or effective ingress/runtime security
configuration was supplied. No actual deployment or target endpoint was
contacted and no configuration was changed. To close this gate, supply the
approved URL and scope, provision test principals via the approved secret
channel, and identify the effective proxy/ingress and runtime configuration
for that deployment.

Until then, unverified items include public DNS and the certificate trust
chain, renewal and protocol policy; HTTP-to-HTTPS redirect and HSTS; upstream
transport or isolation, proxy forwarding trust and direct backend exposure;
headers and browser cookie/CSRF behavior at the real edge; actual live role
mapping, secret mounts/permissions/rotation and auth/rate/body limits across
replicas. The temporary CA, local HTTP upstream, and single-process fixture
do not establish those properties.

## Reproduce the local phases

Run from the repository root with the documented cached images:

```powershell
python tests/v122_tls_acceptance.py --console-image websec-v122-console:local --nginx-image cryptolens-frontend:latest

$tests = @(
  'tests/test_api_security.py'
  'tests/test_security_remediation.py'
  'tests/test_v122_recovery_security.py::test_passive_api_role_matrix'
  'tests/test_v122_recovery_security.py::test_session_expires_server_side_at_ttl'
  'tests/test_v122_recovery_security.py::test_secret_files_reload_roles_and_fingerprint_key'
  'tests/test_v122_recovery_security.py::test_rate_window_and_separate_bearer_buckets'
  'tests/test_v122_recovery_security.py::test_upload_contract_rejects_input_without_queue_or_audit_side_effects'
  'tests/test_v122_recovery_security.py::test_redaction_before_storage_and_in_api_reports_audit_and_worker_logs'
  'tests/test_v121_operations.py::test_api_secret_file_rotation_csrf_idempotency_and_passive_health'
  'tests/test_v121_operations.py::test_login_rate_limit_is_not_scoped_to_unverified_authorization_header'
  'tests/test_passive_workflow.py::test_cancel_requires_privilege_and_cookie_marker'
  'tests/test_passive_routes.py::test_symlinks_and_windows_junctions_are_not_traversed'
  'tests/test_pilot_codeql.py::test_sarif_refuses_primary_locations_outside_source'
)
python -m pytest -o addopts= -o cache_dir="$env:TEMP/websec-v123-deployment-pytest-cache" -v $tests
```
