# Security dashboard

The dashboard is the default view of the existing FastAPI console. It uses
Jinja templates, plain JavaScript, and CSS. Existing research pages remain
under **Research tools**. `Ctrl+K` or `⌘K` opens workspace search.

## What the dashboard counts

- **Total scans** counts passive assessment jobs in the local queue,
  including incomplete jobs. The 30-day count includes only jobs that
  finished successfully in that period. These jobs do not send traffic.
- **Issue analytics** cover the latest 25 successful reports by submission
  order. Issue rows are observations, not distinct or confirmed
  vulnerabilities. Type comes from a recorded CWE, severity from the tool,
  and language from the source filename when one exists. Unavailable
  classifications remain Other or Unknown.
- **False positives** distinguishes a scanner-marked observation from an
  evidence-backed review decision. The model's evaluation false-positive
  rate appears only in Model Performance.
- **Recent activity** shows the last 10 submissions. The Reports view lists
  published reports in the issue analytics window and links to the existing
  JSON, HTML, and Markdown exports. Scans retains its job history.
- **Model performance** identifies the training job or model version for
  each protocol. Development calibration and archived in-domain tests are
  not independent V2.2 evaluation.

## Workflows and access

**Start Manual Scan** opens the offline import form. **Link Repository
Evidence** opens the same form with repository and revision required.
Repository groups appear after linked evidence is processed. The labels
are operator-supplied; there are no standalone add, edit or delete
operations, and the console does not clone or register external hosts.
Team membership, scanner rules, and tokens remain operator-managed.

The Issues view filters by severity, language, and text within the report
window. Selecting a finding reads the specific observation from its saved
assessment. The Dashboard's read-only registry displays the V2.2 hash
and links authorized users to advisory inference only when it is enabled.

The two dashboard reads use existing permissions: assessment data
requires `assess_read`, and published model metrics require `read`.
Imports require `assess_manage`. No schema migration is required.

See the [functional audit and control inventory](DASHBOARD_FUNCTIONAL_AUDIT.md)
and [verification evidence](../reports/dashboard_audit/VERIFICATION.md).
