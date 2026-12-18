# Dashboard audit verification

The [control inventory and repair log](../../docs/DASHBOARD_FUNCTIONAL_AUDIT.md)
describes every page and the available control groups. This report separates
actual browser interactions, API checks, and unexercised operating conditions.

## Functional test matrix

- **Authentication and permissions:** Chrome submitted invalid and valid
  tokens; verified the error, cookie-backed session, profile, logout, and
  subsequent `401`. A viewer can read model evidence but sees assessment
  `403` and cannot import. Research mutations remain gated by the backend;
  Train, Evaluate, and Classify advertise read-only state for a viewer.
- **Navigation and settings:** Chrome clicked all sidebar pages and checked
  hash and visible view; exercised search and Enter, browser Back, desktop
  collapse/expand, mobile menu, settings tabs and theme persistence. The
  OpenAPI link was followed and its returned contract checked.
- **Repository linking and creation:** Chrome clicked Link Repository
  Evidence, checked focus, submitted missing revision (no queued record),
  submitted an invalid file (API `422`, no queued record), then submitted a
  valid local capture. The actual request carries both repository/revision
  and the same-origin marker. A new SQLite connection sees the queued
  record, the worker stores source binding in the report, and the repository
  group appears in the UI. Standalone CRUD: `NOT_IMPLEMENTED`.
- **Job progress, cancellation and audit:** Chrome observed queued,
  running and succeeded states while the real queue and correlator
  processed an upload. Cancel on a second job persisted `cancelled`;
  history, detail, the definitive terminal state, and admin audit log were
  checked. This is local processing only. Server-side tests separately
  exercise queue cancellation and worker lifecycle.
- **Statistics and issue controls:** Chrome verified empty and populated
  KPIs, the type legend, severity/language/text filters, finding modal and
  Open assessment. API tests check the aggregate scope, language buckets,
  damaged rows, and correct selection even for duplicate finding titles.
  The import and publication checks use temporary captured-evidence fixtures,
  not synthetic production statistics.
- **Exports and failure handling:** Chrome downloaded JSON, HTML, and
  Markdown with the actual expected filename and repository contents.
  A browser-only injected `409` verifies that the page remains in place and
  shows the export error. Separately, a browser-only malformed dashboard
  payload verifies rejection and recovery by refreshing the real API.
- **Model registry and inference:** Chrome checked the registered digest,
  independent-test blocked state, role-gated research page link, and request
  payload plus `422` for blank source. The Linux API suite also calls the
  unchanged inference endpoint with the actual seed-42 checkpoint on CPU
  and checks that the result is advisory, uses the registered hash, and
  contains window evidence. No external evaluation or threshold changes.
- **Legacy tools:** Chrome visited each legacy page and exercised Train
  configuration disclosure, cancelled confirmation, and invalid epochs
  (no launch request), Evaluate tab and refresh, Detect example and
  unavailable-state/keyboard gating, and Pilot refresh. A release-model fine-tune or complete
  evaluation was not launched via the browser. The broad regression suite
  includes isolated tiny training/evaluation jobs and checks the existing
  active checkpoint path. Data-dependent archived experiment comparisons
  and Pilot export clicks were not individually certified in Chrome.

## Test evidence and reproducibility

- [Browser JUnit receipt](browser-junit.xml): optional Playwright tests,
  installed Chrome, live loopback FastAPI, and disposable SQLite. Both
  desktop (1440×1000) and narrow mobile (390×844) viewports were exercised.
  **3 passed.**
- [Linux API and regression JUnit receipt](linux-api-junit.xml): Docker
  with network disabled and application, reports and checkpoints mounted
  read-only. **130 passed, 3 failed, 1 skipped.** The skipped UNC-path
  case is Windows-specific. The real seed-42 CPU API test passed.
- [Windows API JUnit receipt](windows-api-junit.xml): **19 passed,
  1 skipped**, including the UNC-path case. The real model test was
  deliberately run on Linux.
- Screenshots: [Overview](screenshots/dashboard.png), [finding details](screenshots/finding-details.png),
  [Reports](screenshots/reports.png), [mobile Issues](screenshots/issues-mobile.png).
  They show test-only evidence from the disposable browser run.

To repeat the browser tests, install `playwright` into the test environment.
On a Windows host with Chrome:

```powershell
$env:WEBSEC_DASHBOARD_BROWSER = '1'
$env:WEBSEC_DASHBOARD_CHANNEL = 'chrome'
$env:WEBSEC_DASHBOARD_SCREENSHOTS = 'reports/dashboard_audit/screenshots'
.\.venv\Scripts\python.exe -m pytest -o addopts= -q --junitxml=reports/dashboard_audit/browser-junit.xml tests/test_dashboard_browser.py
```

For Playwright-managed Chromium, install it with `python -m playwright
install chromium` and leave `WEBSEC_DASHBOARD_CHANNEL` unset. Enable
`WEBSEC_DASHBOARD_REAL_MODEL=1` for the real checkpoint API test on Linux
with the archived tokenizer/config, calibration, and seed-42 checkpoint mounted.

## Remaining issues

- Standalone repository CRUD and editable teams, rules and API keys have no
  backend capability. The passive UI does not pretend otherwise.
- The legacy `/api/detect` validation artifact is bound to another
  checkpoint. It cannot be used with the current active checkpoint. The UI
  now reports this instead of offering a request known to be disallowed.
  Correcting that requires a separately approved binding for the active
  model; nothing in this audit overwrote either model or threshold.
  The saved threshold names `88be9ab1…`; the installed checkpoint is
  `b56e7d1f…`. This explains the two assertions expecting an accepted legacy
  threshold in `test_model_detail_reads_the_completed_finetune` and
  `test_real_detection_uses_bound_threshold`.
- The existing `test_evaluation_smoke_scores_tiny_protocol` expects the
  installed legacy classification head to be skipped for a configuration
  mismatch. The current head scored successfully on the isolated smoke
  inputs, so its `not_run` assertion failed. Its evaluation files were
  written to a temp directory; model-selection behavior was not changed.
- retired binary classifier V2.2 remains research-only. The independent evaluation protocol,
  development threshold, and checkpoint are unchanged. Exact hashes were
  checked against the existing evidence manifests for the registry,
  calibration, inference route/module, independent validation files, and
  both V2.2 and active-model checkpoints.
