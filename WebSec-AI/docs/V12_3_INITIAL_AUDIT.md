# V12.3 initial audit — December 10, 2026

The starting point is V12.2, with a production hold and a recorded regression
of 348 passed and one opt-in model test skipped. That is baseline evidence,
not a V12.3 result. This release adds no target traffic or attack functionality.

## Architecture and inventory

- `src/web/app.py` assembles FastAPI, health, research/Pilot and assessment
  routers. The Jinja shell and `src/web/static/console.js` use capability-gated
  APIs for evidence upload, job state, audit and downloads. The browser does not
  run the operator's source analysis or model assembly path.
- `src/pilot/passive_cli.py` prepares local route inventory, saved HAR/HTTP/ZAP
  evidence, static artifacts and optional model predictions before enqueueing.
  `traffic_evidence.py` normalizes imported data; `passive.py` correlates by
  declared origin or source revision and leaves findings unconfirmed.
  CodeQL SARIF is normalized by `static_analysis/codeql_sarif.py`; raw SARIF
  remains alongside the local analyzer run. HTML and Markdown are escaped
  structured exports of the same job as JSON.
- `passive_jobs.py` owns SQLite schema v2, migrations, WAL, foreign keys,
  fenced job leases, idempotency, cancellation and transactional audit.
  `passive_backup.py` backs up an online database and restores to a fresh path.
  Docker Compose uses a named local volume and a separate, network-disabled
  worker. The worker correlates already prepared data; it does not run ZAP,
  CodeQL, Semgrep, or model inference.
- ZAP API access in `src/pilot/zap/evidence.py` is limited to loopback
  read-only views. The local analyzer adapters consume trusted source and
  rules, and report missing executables separately. The December 10 binary
  model has a pinned checkpoint, tokenizer manifest, validation threshold
  artifact, base model configuration and separate held-out evaluation.
- The wider tree includes research, training, dataset and legacy Pilot code.
  Those pipelines, database state, and artifacts are outside this RC's
  modification scope unless a demonstrated release defect calls for a fix.

## Prior verification and gaps

V12.2 exercised real CodeQL, Semgrep, isolated ZAP offline fixtures, CPU/CUDA
inference, container replacement, OOM/expired claims, local encrypted
restore, loopback TLS, and RBAC. See [V12.2 acceptance](V12.2-READINESS.md).
The prior soak harness primarily exercised repeated HAR, not the RC's mixed
workload. Its unfinished log cannot establish a full-duration pass.

The reviewed VulnShop session, deployed certificate/proxy configuration,
independent backup host and Windows native stability disposition are open.
First-chance exceptions in the Windows thread-creation unwind path were
observed even when inference exited normally. Existing deployment is a shared
workspace, not tenant isolation; sessions and rate limits are process-local.
Local developer mode without credentials must not be used in production.
API and CLI upload limits differ by design; queue list and audit views are
bounded. Health and tool availability do not verify evidence completeness.
Normalized paths and alert text can still contain private information.

## Change boundary and verification order

Use the existing APIs and worker. Add opt-in RC harnesses, focused tests and
the requested reports. Change production code only for a reproduced defect,
with a regression. The acceptance report is the status surface for this RC;
do not add a separately maintained dashboard status.

1. Recompute the checkpoint and artifact hashes; exercise CPU/CUDA and
   failure handling without changing the model or calibration.
2. Verify local analyzer execution, imported evidence and report lineage.
3. Start a fresh mixed offline soak and preserve all results, including the
   first failure if any. Run separate destructive tests against throwaway
   databases and containers.
4. Verify local ingress/security, recovery, native diagnostics, performance
   and Docker. Keep deployment-dependent checks open when inputs are absent.
5. Run the full regression and publish the supported release decision.
