# Dashboard functional audit

## Architecture reviewed

- `src/web/templates/index.html`, `dashboard_shell.html` and `retired_binary_classifier-v22.html` render the console and the opt-in research form. `dashboard.js`, `console.js`, `retired_binary_classifier-v22.js`, `theme-init.js`, and their CSS bind controls and render responses. Sidebar pages use hash navigation, with a separate URL for V2.2.
- `src/web/app.py` mounts the static files, API routers, middleware, and optional research page. `dashboard.py` projects data read-only; `passive_api.py` owns import, status, cancellation, audit and export; `api.py` owns auth and existing research workflows.
- Passive persistence is SQLite (`src/pilot/passive_jobs.py`): jobs, audit events and worker heartbeat, with versioned initialization and idempotency migration. The existing worker claims jobs, writes report state, and invalidates a claim on cancel. Research run summaries and registry evidence are files, not SQL rows. No schema change.
- `src/web/auth.py`: the server remains the authority for viewer, analyst, researcher and admin. Same-origin browser sessions and bearer permissions are unchanged.

## Page and control inventory

The following inventory distinguishes durable operations, read-only remote operations, and local UI actions. Repeated controls sharing one handler are grouped. An inventory entry is not a claim that every operating mode was exercised.

- **Global shell:** Skip to content; Workspace breadcrumb; desktop collapse; mobile navigation toggle and Escape; theme button; Recent activity dialog and job links; Search, Ctrl/Cmd+K, results and Enter; Settings shortcut; profile, dialog close, and log out. Main nav, Research tools disclosure, back/forward/hash and numeric page shortcuts are local navigation. Sign in sends `{token}` to `POST /api/auth/session`, confirms with `GET /api/auth/status`; log out revokes the cookie session with `POST /api/auth/logout`.
- **Dashboard:** Refresh fetches `GET /api/dashboard/assessments` and `/model`; KPI cards, chart legends, distributions, and tables display the response. View issues, View all repositories, View scans, and recent activity Open navigate locally. Critical issue titles fetch a specific finding via the published job. Model protocol selector switches validation, development calibration, historical in-domain test, and independent test without merging them. The registry hash is read-only; the inference link is shown only when the opt-in route and role allow access.
- **Issues:** Refresh; text search; severity and language selectors; title buttons; finding dialog close and Open assessment; horizontally scrollable result table. Filters apply to the bounded issue window, not all historical records. Finding details fetch `GET /api/passive/jobs/{id}` and resolve the selected record, not another same-title finding.
- **Repositories:** Refresh and severity breakdown. Link Repository Evidence opens the Scans import form with repository and revision required together. These labels are persisted on the evidence workflow; no standalone repository is created.
- **Scans:** Start Scan, Start Manual Scan, and sidebar Scans; source-binding disclosure; repository and revision; capture format (HAR, ZAP JSON, HTTP, assessment manifest); file picker; Queue import (`POST /api/passive/jobs/{kind}`, raw file body, request marker, idempotency key and optional paired query parameters). History and detail (`GET /api/passive/jobs` and `/{id}`) poll while visible. Cancel assessment (`POST /{id}/cancel`) checks the persisted response status. Admin Load audit log (`GET /api/passive/audit?job_id=...`). Published evidence disclosures and per-record summaries show routes, traffic, alerts, static analysis, AI, model binding, findings, tools, and limitations; exports are JSON, HTML, and Markdown.
- **Reports:** Refresh, Open scans and the three format links. Exports call `GET /api/passive/jobs/{id}/report?fmt=...`; downloads retain format and filename, and errors stay in the dashboard.
- **Settings:** General, Teams, Rules, Context, API Keys (sidebar and intra-page tabs); browser-local theme; access summary; pilot readiness, repositories, and API documentation links. Only appearance is editable here.
- **API Documentation:** OpenAPI JSON link (`GET /openapi.json`) and text descriptions.
- **Training readiness:** Dataset / Train / Evaluate / Detect shortcuts; readiness from `/api/status`. **Dataset:** display-only matrices from `/api/dataset/summary`. **Model:** display-only active checkpoint, history and bound threshold from `/api/model`; not the V2.2 registry.
- **Train:** device, epochs, smoke step limit, freeze encoder, Run smoke, Start full fine-tune, confirm/cancel dialog, Stop, config disclosure and scrollable log. Start/stop use `/api/train/start` and `/stop`; progress/history/events/logs/checkpoints use read APIs. Only admin can launch or stop.
- **Experiments:** archived job rows and row-specific load (`GET /api/experiments/{id}`), selection checkboxes and Compare selected (two to six compatible archival records). JSON and CSV exist as authenticated API exports; this view does not add a new export button.
- **Evaluate:** device, Run evaluation (`POST /api/evaluate/run`), Refresh latest, Overview/Metrics/Confusion/Curves/Language/CWE/Calibration/Threshold/Stats/Protocols/Details tabs, CWE sort and data-dependent majority baseline disclosure. Existing status, logs, latest and threshold reads remain. Only authorized researchers/admin can run evaluation. The existing stop API is not exposed as a new control.
- **Detect (legacy):** language, input, Load example, Classify and Ctrl/Cmd+Enter. Checks `GET /api/detect/checkpoint` and `GET /api/evaluate/threshold` before allowing `{source_code,language}` to be posted to `/api/detect`. Not the V2.2 inference route.
- **Pilot:** Refresh saved evidence, saved ZAP JSON/HTML/Markdown links (when a snapshot exists), discovered URL and evidence disclosures. These read saved evidence only.
- **V2.2 research:** back to console, language, source file label, device, source and Run advisory inference (`POST /api//predict`). The backend requires a real researcher/admin session and opt-in route. No production model or protocol changes.

## Broken or incomplete controls and repairs

- “Add Repository” implied standalone CRUD. It now says **Link Repository Evidence** and explains exactly what persists.
- Issue titles formerly navigated to the parent scan. They now load the correct published record and show source location, advisory status and risk rationale. Added distinct severity and language selectors.
- Malformed successful responses could fail during rendering or look empty; dashboard views now show an explicit error and Retry via Refresh. A damaged persisted report no longer suppresses other reports or all-time counts.
- Submissions now show persistent validation/upload feedback, reject invalid source labels or oversized files before POST, preserve the idempotency key across retry, and restore controls after failures. Cancellation shows the actual terminal status. Polling preserves untouched history controls and shows loading when switching jobs.
- Report downloads now validate the returned format and retain the page on failure. General returns to its own tab instead of inheriting the last configuration tab.
- Added the read-only research registry identity and capability-aware inference link. Read-only roles no longer see enabled mutation buttons they cannot use; the legacy Classify keyboard shortcut also respects disabled/unavailable state.
- The legacy readiness `GET /api/status` used to rewrite the readiness report even for read-only users. It now computes the same response without creating files; the explicit report-generation command still writes its artifacts.

## Not implemented or out of scope

- **NOT_IMPLEMENTED:** standalone repository Add/Edit/Delete, remote registration or cloning, editable teams/rules/API keys, a persistent notifications inbox, and editable review dispositions. No API responses simulate these features.
- **NOT_IMPLEMENTED:** active scan execution or remote cancellation. The dashboard imports local captured evidence and can cancel the local processing job only.
- Issue/repository/report projections are bounded (25 completed reports; up to 100 issue and repository rows), while all-time scan totals use the whole SQLite queue. Passive job history shows up to 100 submissions. No pagination or destructive actions were added.
- Development calibration is distinct from external calibration; independent V2.2 results are still blocked. Model findings are advisory.
