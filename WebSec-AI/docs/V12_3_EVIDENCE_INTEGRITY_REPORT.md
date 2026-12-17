# V12.3 evidence integrity — Windows, December 10, 2026

**VERIFIED** for the focused offline import, correlation, and report-export
paths. Neither tool observations nor model predictions confirmed a
vulnerability, and endpoint test coverage remained unset. The reviewed
VulnShop capture is separately **BLOCKED**; the isolated ZAP run did not
clear that gate.

## What the regression verifies

- **Deduplication and provenance:** the mixed job ingested two byte-distinct
  HTTP captures with the same observation. The worker kept one row and
  both SHA-256 and source-index references. It retained the imported ZAP
  source/index/input digest, the static SARIF row reference, and all input
  artifact SHA-256 values. Matching route links required a declared origin
  or matching source revision.
- **Malformed imports:** a valid row survived alongside an invalid row
  with a bounded warning. Existing coverage also rejected wholly invalid
  or unsupported imports and verified that failed ZAP collection did not
  replace the prior snapshot.
- **Redaction and export parity:** saved JSON, decoded HTML `<pre>` and
  decoded Markdown code blocks matched the stored job as structured JSON.
  The HTML safely rendered literal markup as data. Fixture query, header,
  cookie, body, raw alert evidence, raw static snippet and raw model input
  sentinels were absent from the exports. The V12.2 storage/API/audit/worker
  redaction test also passed. This does not assume arbitrary paths or alert
  titles are safe to publish.
- **Unconfirmed predictions:** two high-scoring predictions came from a
  synthetic predictor through the production classifier and queue. Only the
  exact repository/revision/path/range match linked to the finding. Both
  predictions had `confirms_vulnerability: false`; both findings remained
  `needs_validation`, `confirmed: false`. Static severity, not model
  probability, determined the triage score. This is report verification,
  not checkpoint accuracy or inference verification.

The report envelope carries the assessment ID and job timestamps. Captured
HTTP timestamps are retained when parseable, and live ZAP collection records
the snapshot import time separately. The current schema does not attest
a separate occurrence/creation time for each alert or finding when the
input lacks it. Rule IDs, input digests and evidence indices are lineage,
not authenticated copies of the original evidence; original captures and
SARIF remain subject to operator storage and retention.

## Reproduced defects and fixes

1. **Markdown changed valid JSON string contents.** Python `splitlines()`
   treated Unicode line separator (U+2028), paragraph separator (U+2029)
   and next line (U+0085) as report line boundaries. It inserted a literal
   newline into the Markdown code block; the same job decoded correctly
   from JSON and HTML. The formatter now splits on actual JSON formatting
   newlines and preserves each character. All three variants round-trip.
2. **Nested Windows Semgrep observations were rejected on passive import.**
   The analyzer adapter serialized a backslash-separated relative path, while
   the importer requires a portable path. The adapter now emits a POSIX-style
   path after the existing path containment check, including in the fallback
   evidence reference. The same fixture imported successfully after the fix;
   the real 1,000-file fixture also imported successfully. See the
   [static-analysis record](V12_3_STATIC_ANALYSIS_VERIFICATION.md).
3. **Text exports omitted JSON's path-redaction projection.** The first
   Docker mixed rehearsal failed report equality, and a Windows fixture
   independently reproduced absolute filesystem path disclosure in the text
   exports. HTML and Markdown now use the same path projection as JSON.
   The [regression](../tests/test_v123_report_export_redaction.py) also checks
   that a relative SARIF reference survives in all three exports. It passed
   in the 13-case follow-up selection, and the corrected Docker rehearsal
   passed export parity. The public projection can redact strings that look
   like absolute paths; CLI and stored evidence are unchanged.

## Test and evidence record

The [five added cases](../tests/test_v123_evidence_integrity.py) reproduced
four failures before the fixes (three Unicode variants and one Windows
path); the space variant passed. The focused run with the pinned CodeQL
CLI on the test process's `PATH` passed **84 tests, no skips**, exit **0**,
in **41.434172 s** wall time. Without the CLI it passed **83 tests** and
skipped only the installed-CodeQL case, exit **0**, in **17.209309 s**.
Both runs reported the existing Starlette TestClient deprecation warning.

The focused set included `test_v123_evidence_integrity`, `test_passive_workflow`,
`test_passive_traffic`, `test_passive_jobs`, `test_zap_evidence`,
`test_zap_reviewed_session_acceptance`, `test_pilot_static_evidence`,
`test_pilot_status`, `test_pilot_codeql`, and the focused V12.2
storage/API/audit/worker redaction test.

`logs/v123-integrity-evidence-7e11/` contains the failing reproduction
(`reproduction.stdout.log`), passing results (`focused*.stdout.log`),
process exit/timing JSON, and the saved parity exports from the four
fixtures under `focused-cli-tmp/test_published_reports_have_id*/report.*`.
Tool evidence is indexed in the [static](V12_3_STATIC_ANALYSIS_VERIFICATION.md)
and [ZAP](V12_3_ZAP_PASSIVE_VERIFICATION.md) reports. Existing V12.2 evidence
and deployment data were not used as write targets.
