# V12 passive and static analysis

V12 adds an assessment path alongside the existing Pilot and model console.
It does not crawl, replay traffic, send probes, start or stop ZAP scans, or
mark any endpoint as tested. An imported alert is an observation, not a
confirmed vulnerability.

## Architecture and reuse

- The FastAPI console, API tokens, session cookies, body-size checks, and
  health routes remain in place. The **Assessments** view polls a dedicated
  read endpoint for persisted job state. **Model**, **Evaluate**, and **Pilot**
  remain separate.
- Statically inspect a local source tree without importing project modules
  or running its build. Common literal FastAPI, Flask, Django, Laravel, and
  Express registrations are recognized. Mounts are resolved where possible;
  dynamic paths, regular expressions, generated routers, arbitrary framework
  plugins, and runtime middleware registration are not fully resolvable.
  Auth references are naming/syntax hints, not proof of enforcement.
- Normalize captured evidence before putting it on the queue. Keep recognized
  header names, known content types, cookie counts/flags, status, timestamps,
  and scheme/authority/path. Drop bodies, credentials, query strings,
  fragments, cookie names/values, and arbitrary header values. Paths and
  bounded alert titles can still contain private data. The SHA-256 digest
  identifies the file supplied by the operator; it does not attest that
  the capture was authentic.
- A local SQLite schema records jobs, transitions, results, and heartbeat.
  The worker only correlates normalized evidence and does not need network
  access. It commits result and status together. Expired claims are recovered
  after a five-minute lease, with a maximum of three attempts per job. A failed
  processor reports a terminal error. Cancellation prevents publication,
  even from a worker that was already processing the job, but does not stop
  that callback immediately. ZAP state is never changed.
- A route can be linked to observations only for the operator-declared
  deployment origin and a single method/template match. ZAP alerts can link
  to captures with the same origin, method, and path. This is endpoint
  context, not a request ID match. Source associations use a declared
  repository and revision; AI and static evidence also need identical file
  and line ranges. Different rules/tools are not merged merely because they
  mention the same file. Risk is a transparent mapping from reported
  tool severity to triage priority, not business risk or model confidence.

## Run locally

Use the existing project environment. From the repository root, run the web
console and worker in separate terminals. Both use `reports/passive/assessments.sqlite3`
by default; set `WEBSEC_PASSIVE_DB` to the same absolute path in both terminals
to override it.

```powershell
python -m src.web --host 127.0.0.1 --port 8765
python -m src.pilot.passive_cli worker
```

In the **Assessments** tab, upload previous traffic and review history,
normalized evidence, risk rationales, and downloadable JSON, HTML, and
Markdown reports. The console upload cap is 1 MB. Local import additionally
supports larger input up to the format-specific bounds. CLI normalization,
source extraction, external tool execution, and model inference run before
queue submission. Restart recovery applies to jobs that have been accepted
by the queue.

In authenticated deployments: analysts can read reports, researchers can
also submit and cancel jobs, and admins can additionally read audit events.
This is a shared assessment workspace, not a multi-tenant deployment.
Configure existing `WEBSEC_API_TOKEN(S)` via secrets supplied to the process.
Do not expose token-free local development mode.

### Input formats

- `har`: JSON `log.entries` with standard HAR request/response fields.
- `zap`: portable JSON containing `urls`, `discovered_urls`, `alerts`,
  and/or `messages` from an existing session. Core messages use
  `requestHeader`/`responseHeader`; origin-form requests need an explicit
  origin or a recorded scheme. Native ZAP database/session archives are not
  extracted. A ZAP record is labelled passive only when its `sourceid`
  identifies a passive alert; offline records without that provenance are
  explicitly unknown. ZAP's Core alert source ID is `3` for passive and `2`
  for manual alerts.
- `http`: JSON array or `{"records":[...]}` of captured request/response
  records. Accepts nested `request`/`response` or flat `url`, `method`,
  `status`, `request_headers`, and `response_headers`.
- `assessment`: `{"artifacts":[{"kind":"har","data":{...}}]}` bundles inline
  HAR/ZAP/HTTP evidence. Local paths and remote URLs are never loaded from
  an upload.

```powershell
python -m src.pilot.passive_cli submit --source 'E:\Projects\VulnShop_Lab' `
  --origin 'http://127.0.0.1:3000' --capture har 'C:\private\saved.har'
```

The origin only identifies a deployment in reports. Source-only inventories
do not require the lab or ZAP to be running. Do not bind a capture to a source
revision that you cannot identify.

### ZAP read-only API

With an existing ZAP API on literal loopback, set `WEBSEC_ZAP_API_URL`,
`WEBSEC_ZAP_LAB_URL`, and `WEBSEC_ZAP_API_KEY` as necessary (defaults:
`http://127.0.0.1:8090` and `http://127.0.0.1:3000`). Run on the ZAP host:

```powershell
python -m src.pilot.passive_cli zap-health
python -m src.pilot.passive_cli submit --zap --wait-passive-seconds 30
```

The command calls only loopback API views and never contacts the lab.
Redirects are rejected. Live collection retains the configured exact origin
and positively identified passive alerts; the number excluded for lack of
passive provenance is recorded. Passive queue counts are session-wide and
do not establish target coverage or a stable session ID. Ctrl+C cancels the
import before queue submission, not ZAP's passive processing.

### Static tools and model

Use the existing [Semgrep and CodeQL commands](V11-DEPLOYMENT.md#codeql-local-source-analysis)
with trusted installed rules/suites. Supply each resulting structured artifact
with `--static FILE` and supply `--repository NAME --revision REVISION` with
`--source` to enable source associations. Tool availability and execution
status are distinct; a missing CLI is reported as `NOT_AVAILABLE` in a V12
assessment, and incomplete artifacts never contribute findings.

Optional `--snippets FILE --device cpu` (or `cuda`) accepts
`{"items":[{"input_kind":"source_code","language":"python","source_code":"..."}]}`.
Add repository, commit, file path, and start/end line metadata to correlate
with static evidence. Snippets are classified in bounded batches by the
verified December 10 checkpoint only. The threshold is loaded from its
bound validation artifact (0.45 for the verified release); the report
records provenance and does not import historical metrics. To rerun calibration
or held-out evaluation use the [checkpoint reproduction commands](V11-DEPLOYMENT.md#reproduce-the-december-10-result).

## Container deployment and recovery

Give UID 10001 write access to the shared `reports/passive` directory, load
`WEBSEC_API_TOKEN` via your process environment, and run:

```powershell
docker compose --profile cpu --profile passive up --build websec-cpu passive-worker
```

The web port is published on host loopback. The worker has no network and
only mounts the assessment storage. The existing GPU console can share the
same assessment database with this CPU worker; model inference is a separate
operator command. SQLite storage must be on a local filesystem, not a
network share. Health checks cover the web process and worker heartbeat.

Back up assessment storage to a restricted directory outside the web root:

```powershell
python -m src.pilot.passive_cli backup 'C:\private\backups\v12-assessments.sqlite3'
```

The command uses the SQLite backup API, verifies the copy and refuses to
overwrite an existing file. To test restoration, point an isolated console
and worker at a copy using `WEBSEC_PASSIVE_DB`, confirm history and reports
match, and verify an assessment runs. Stop web/worker processes before
switching database paths or downgrading. Keep the prior image, config and DB
snapshot; restore the corresponding set together. The schema migration does
not rewrite prior Pilot reports or training files. Audit trails are
append-only through the application, not tamper-proof against filesystem
administrators. Back up model artifacts separately.

## Verification

- The full suite exited successfully: **296 passed, 1 skipped**. The skip
  requires the real CodeQL CLI and a local query suite. Windows native
  access-violation diagnostics still appeared during model tests even though
  the assertions and process succeeded; the underlying issue is not resolved.
- Separate submitter, worker, and authenticated localhost console processes
  produced and returned a source-only report with **44 VulnShop routes**.
  No target HTTP requests were sent and no tested coverage was asserted.
- Semgrep **1.189.0** completed a local run with the checked-in defensive rule.
  It returned zero observations for that ruleset, not a clean bill of health.
  CodeQL SARIF and lifecycle tests passed with fixtures.
- Real retired binary classifier CPU and CUDA batch tests matched single-snippet inference.
  Two fresh CUDA runs of the pinned December 10 checkpoint evaluated the
  454 bound held-out examples at threshold **0.45** and produced identical
  prediction artifacts (SHA-256 `78876d50de01201e04e908154042171630200e20e43a8cc6e22fc9607c727504`).
  Both had macro F1 **0.5874**.
- ZAP was not listening on the configured loopback port. Passive queue
  reads, source-ID filtering, redaction and snapshot behavior were exercised
  with fixtures only. Compose configuration validated; the Docker daemon was
  unavailable, so container runtime health and container recovery were not tested.

## Release limits

V12 is a production-oriented implementation, not a production-readiness
certification. Tool preparation is not scheduled by the assessment worker.
No general anonymization, distributed queue, evidence retention policy, or
tenant isolation is claimed. Validate live tool availability, authenticated
deployment, proxy configuration, and recovery on the intended host before
using this for shared or regulated evidence.
