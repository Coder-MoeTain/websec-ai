# WebSec-AI V12.3 production acceptance — December 10, 2026

**HOLD — PRODUCTION BLOCKERS REMAIN**

V12.3 is a passive and static analysis release candidate. Verification ran
on the Windows development host and disposable Linux Docker resources, not
the production deployment. No crawls, replays, target probes, active scans,
or model training were run. Existing assessment data, model weights, threshold,
and deployment contract were preserved.

## Verification results

| Area | Status | Evidence | Outstanding issues |
|---|---|---|---|
| V12.2 baseline | VERIFIED | [Initial audit](V12_3_INITIAL_AUDIT.md) | Baseline is not release acceptance |
| Frozen retired binary classifier identity and `0.45` calibration | VERIFIED | [Model integrity](V12_3_MODEL_INTEGRITY_REPORT.md) | Repeatability is not accuracy |
| Full-duration mixed workload | IMPLEMENTED BUT NOT VERIFIED | [Soak procedure and rehearsal](V12_3_SOAK_TEST_REPORT.md), [live summary](../reports/v12_3/soak_test_report.json) | Requires a successful terminal verdict after 86,400 continuous seconds |
| Reviewed VulnShop ZAP passive session | BLOCKED | [Real ZAP fixture vs. reviewed session](V12_3_ZAP_PASSIVE_VERIFICATION.md) | Approved nonempty session and loopback API configuration not supplied |
| Semgrep and CodeQL on local fixtures | VERIFIED | [Static analyzer execution](V12_3_STATIC_ANALYSIS_VERIFICATION.md) | Not a claim of analyzer coverage |
| Worker, SQLite, and local Docker | VERIFIED | [Worker and database](V12_3_WORKER_AND_DATABASE_VERIFICATION.md), [Docker](V12_3_DOCKER_ACCEPTANCE_REPORT.md) | Local single-volume deployment only |
| Actual deployment ingress and security | BLOCKED | [Local TLS and API security](V12_3_DEPLOYMENT_SECURITY_REPORT.md) | Approved hostname, effective ingress configuration and test principals needed |
| Off-host backup and recovery | BLOCKED | [Local encrypted recovery](V12_3_DISASTER_RECOVERY_REPORT.md) | No independent destination, recovery host, custody or approved retention configuration |
| Windows native inference | PARTIAL | [Native diagnostics](V12_3_WINDOWS_NATIVE_DIAGNOSTICS.md) | Native production scoring on the tested Windows image is excluded |
| Evidence and reports | VERIFIED | [Evidence integrity](V12_3_EVIDENCE_INTEGRITY_REPORT.md) | Fixture scope; original bytes require protected custody |
| Performance | PARTIAL | [Measured workload](V12_3_PERFORMANCE_REPORT.md) | Actual deployment capacity and 24-hour resource behavior not established |
| Full regression review | VERIFIED | [Test result artifact](../reports/v12_3/test_results.json) | One standalone model-wrapper skip; equivalent workloads executed separately |

The full suite collected **364** tests: **363 passed, 1 skipped, 0 failed,
0 errors**, exit **0**, in **120.65 s** (JUnit: 120.633 s). The process
enabled the CodeQL 2.27.6 path, RC Docker worker image, OpenSSL and fresh model
diagnostic artifacts. The only skip was the opt-in native model pytest
wrapper; the standalone CPU/CUDA runs supplied that execution evidence.
That skip does not block the regression gate. The observed first-chance
exceptions still limit Windows production scoring independently. The suite
retained the existing warning and native diagnostic output.

## Material defects identified and addressed

- Windows Semgrep could emit a backslash-separated relative path that the
  passive importer rejected. The adapter now emits portable source and
  evidence references after its existing containment check.
- Markdown export inserted a line break for certain Unicode characters
  inside valid JSON. It now indents only JSON formatting newlines.
- HTML/Markdown did not apply the JSON path-redaction projection. They now
  share it, with a regression verifying a private path is not returned and
  a relative SARIF reference is preserved. The first failing soak and
  repro artifacts are retained.

## Open risks and release gates

- **High — data recovery and capacity:** A local encrypted restore and short
  fault drills do not demonstrate site-loss recovery or continuous operation.
  Require both an independently retained encrypted copy that restores on a
  clean host and a successful full-duration mixed soak.
- **High — deployment security:** Require hostname and chain verification,
  certificate expiry/rotation, effective HTTP-to-HTTPS policy, proxy/header
  behavior, production sessions and role checks at the approved ingress.
  Isolated TLS did not verify those deployment-specific settings.
- **High — lab provenance:** Require a reviewed, nonempty VulnShop capture
  and exercise the read-only collector and persisted reports against it.
  Synthetic fixture output must not stand in for approved lab evidence.
- **Medium — Windows native stability:** The demonstrated Windows thread
  unwind exceptions remain unexplained. Exclude native Windows production
  model scoring on the tested image. Serial controls and normal exit are
  not release qualification; support another runtime only after verification.
- **Medium — shared workspace:** Keep a single authenticated console and an
  approved shared trust boundary. Session and rate-limit state is in-process,
  and RBAC is not project or tenant isolation.
- **Low — operator visibility:** Bounded lists and normalized public exports
  are not historical archival or anonymization. Preserve raw reviewed
  evidence under appropriate access controls where required.

No unremediated critical defect was demonstrated in the isolated runs.
That is not a security guarantee for the unverified deployment. Production
acceptance additionally requires a reviewed full regression, verified
evidence integrity, and no open critical security or data-integrity defect.

## Verified environment and deployment path

Windows 11 Pro x64 build 26300, Intel Core i9-14900KF, 31.84 GiB RAM,
Python 3.12.10, RTX 5080 with driver 610.88 and PyTorch 2.11.0+cu128 for
host model diagnostics. Docker Desktop Linux Engine 29.1.2 and Compose
2.40.3 exercised local CPU console/worker containers on a named volume.
The GPU smoke test is a model verification, not approval of Windows
production inference. The deployment and recovery steps retain the
[supported topology](V12.1-DOCKER.md) and [operating guide](V12.1-OPERATIONS.md).

This report is the RC status surface. No dashboard state, API behavior or
production configuration was added solely to display it.
