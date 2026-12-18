# WebSec-AI V11: architecture audit and delivery plan

Release gate: **experimental**. This audit refers to the current workspace, including its local changes. Existing training, evaluation, and Pilot paths remain in place.

## What exists

- `src/web/app.py`, `api.py`, `auth.py`, and `middleware.py` serve the FastAPI console. Capability checks, session cookies, request IDs, body limits, and rate limits exist. Local development can run without tokens; sessions and limits are process-local. `health.py` probes liveness, model artifacts, and storage, not external worker health.
- `src/web/jobs.py` manages training and evaluation subprocesses and file-backed state. Training has cancellation and process-identity recovery. These jobs are not a durable multi-worker assessment queue.
- `src/pilot/workflow.py` accepts recorded authorization and evidence. Scope, endpoint coverage, source correlation, review, and metrics run offline on saved cases. `src/pilot/zap/evidence.py` checks the local lab identity and reads existing ZAP API views. It does not generate traffic through ZAP. Imports use an atomic latest snapshot, not task or alert history.
- Semgrep can analyze a local project and normalize JSON. The CodeQL follow-up adds local database creation, query execution, and SARIF evidence import. The Pilot console shows saved evidence and review results; it is not an execution monitor. Reports include Pilot Markdown and saved ZAP JSON/HTML/Markdown. Existing tests cover API authorization, checkpoint/threshold binding, offline evidence, and mocked ZAP reads.
- retired binary classifier inference, tokenizer verification, validation calibration, and test evaluation already exist. Checkpoint and threshold digests are distinct from training or feature claims. The current model is a binary snippet classifier. The mutable training summary is not itself proof that a job produced a particular weight digest.
- There is no application database ORM or migration directory in the WebSec-AI runtime. Canonical and historical state lives in JSON, JSONL, reports, and model files. VulnShop's database is separate. CPU and GPU container definitions exist; the console binds to loopback **inside** the container, so an internal health probe does not establish access through the published host port.

## Security and integrity gaps

- An accepted split-manifest hash is not enough: calibration must also verify the actual validation bytes against the manifest and reject changes before publication. A stale verification report or previous threshold must never authorize newly saved weights.
- Process-local locks, cookies, rate limits, and JSON writes do not support multiple server replicas safely. Report evidence may be sensitive; do not make mounted report directories public. Existing logs are not an immutable audit trail.
- Pilot scope is an evidence filter, not an outbound network security boundary. Imported alerts or model scores do not prove an endpoint was tested or a vulnerability was confirmed.
- Tool presence is not execution evidence. Static results must retain diagnostics and source provenance; an unavailable CLI or partial result must not report a clean run.
- A production deployment needs an authenticated ingress, separately scoped service identities, restricted volumes, and tested backup/restore. Do not opt into open access for network deployment.

## Incremental plan and storage migration

1. Reuse the model verifier and calibrator. Verify the December 10 weights and bound validation file, preserve the old operating point, recalibrate using validation only, then evaluate the matching checkpoint on a separate held-out split. Record provenance and retain the original reports.
2. Harden local static-analysis ingestion and retain execution diagnostics. Keep imported observations, source predictions, and reviewer conclusions distinct. Attach risk rationale only to evidence-supported fields.
3. Before moving beyond one console process, introduce a versioned database schema for assessments, job transitions, scoped assets, observations, evidence references, reviews, and append-only audit events. Use unique source-ID keys scoped to source and assessment, foreign keys, transactional imports, and indexes on assessment/status/time. Backfill existing files with content hashes, reconcile counts, and keep the original files available for rollback. There is no database migration in this increment.
4. Verify the existing console deployment and tighten evidence access before exposing a shared deployment. Add integration gates for database recovery, authorized evidence import, reproducible model evaluation, and verified backups before any production declaration.

The active scanner, associated worker lifecycle, and exploit-reproduction acceptance tests are not part of this delivery. A saved ZAP session may be imported and reviewed; that is not active scan execution or proof of coverage.

## What this increment verified

- The installed December 10 checkpoint (`88be9ab1…`) passed SHA-256, configuration and tokenizer checks. Epoch 2 and its validation metric agree with recorded job `train-20261210T030349Z-15bd682c`, but the legacy weights do not embed a job ID; the manifest does not assert an attested job association. New training saves embed the job ID.
- A new CUDA run chose **0.45** from 443 validation records in dataset `1.0.0`. The earlier threshold artifacts were archived. Both calibration and evaluation used only the source snippets as model input; labeled source locations were not used to crop inputs. The bound held-out CUDA evaluation scored 454 records: precision **61.5%**, recall **84.7%**, macro F1 **0.587**, false-positive rate **64.4%**. Two CUDA evaluation runs produced byte-identical prediction files. The high false-positive rate rules out treating model output as a release gate. CPU and CUDA API inference returned identical scores on one harmless test snippet. No learned CWE, exploitability, or localization claim was made.
- Semgrep 1.189.0 executed on the local Python source tree using the checked-in defensive rule. It exited successfully with zero observations for that ruleset; a separate real fixture found a known marker. Local rules are required and partial runs cannot be imported as complete.
- The lab homepage returned HTTP 200 on `127.0.0.1:3000`. The ZAP endpoint on `127.0.0.1:8090` refused connection. No new live ZAP observations or lab testing coverage were recorded. CodeQL remains unavailable on this host; automated fixtures verify the adapter, but real database creation and query execution remain unverified here.
- Both Compose profiles passed configuration validation. The Docker daemon was unavailable, so no image build, container run, GPU container compatibility, or backup restoration is claimed.
- All **233** tests passed in the full isolated regression run, including API authorization tests. The Model page and detection API were also exercised against the live local console. Windows native access-violation diagnostics still appeared during the test run despite a successful exit. The underlying native issue is not resolved.
- After the CodeQL follow-up, the full suite finished with **240 passed, 1 skipped**. The skipped integration test requires a real CodeQL executable and an installed local query suite.

## Files and artifacts

- Model lineage and evaluation: `src/training/{lineage,threshold_calibration,checkpoint_verify,train,evaluate}.py`, `src/model/inference.py`, `src/packaging/checkpoint_export.py`, and `src/pilot/model_predictor.py`.
- Evidence ingestion: `src/pilot/static_analysis/{semgrep,__main__}.py`, `src/pilot/workflow.py`, and `config/semgrep/defensive.yaml`.
- Console and deployment: `src/web/{api,services}.py`, `src/web/static/console.js`, `docker-compose.yml`, `README.md`, and this and the [deployment guide](V11-DEPLOYMENT.md).
- Tests: `tests/test_checkpoint_integrity.py`, `tests/test_threshold_consistency.py`, `tests/test_e2e_workflows.py`, `tests/test_web.py`, and `tests/test_pilot_static_evidence.py`.
- CodeQL follow-up: `src/pilot/static_analysis/{codeql,codeql_sarif,__init__,__main__}.py`, `src/pilot/correlate.py`, the Pilot finding view, and `tests/test_pilot_codeql.py`. See the [CodeQL setup and test instructions](V11-DEPLOYMENT.md#codeql-local-source-analysis).
- Generated: [held-out evaluation](../reports/evaluation_results.json), [validation calibration](../reports/evaluation/threshold_calibration.json), [manifest](../reports/evaluation/model_versions/retired-binary-88be9ab1defade4c3e5261333a8dc807a8e061c0476c16e1936ababa3e380197/CHECKPOINT_MANIFEST.json), [Semgrep result](../reports/pilot/v11-semgrep.json). The original threshold and evaluation remain in `reports/evaluation_history`.
