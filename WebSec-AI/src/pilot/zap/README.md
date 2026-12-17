# Import an existing ZAP session

WebSec-AI reads an existing OWASP ZAP session and saves a JSON assessment
snapshot in `reports/pilot/zap/latest.json`. The importer does not start or
control scans. The console reads the saved file; visiting the Pilot tab
does not contact the lab or ZAP.

1. Use a reviewed, existing ZAP session and its recorded target origin. The
   target does not need to be running.
2. With the ZAP API already listening on a separate loopback port, run from
   the WebSec-AI workspace:

   ```powershell
   $env:WEBSEC_ZAP_API_URL = 'http://127.0.0.1:8090'
   $env:WEBSEC_ZAP_LAB_URL = 'http://127.0.0.1:3000'
   python -m src.pilot.zap.evidence
   ```

   Supply the API key to the importer process as `WEBSEC_ZAP_API_KEY` if
   required by the ZAP instance. The key is sent only to the loopback ZAP API.
3. Open **Pilot → OWASP ZAP evidence** to view the snapshot or download JSON,
   HTML, or Markdown.
   Re-run the import to refresh it. An unsuccessful import keeps the previous
   snapshot intact.

To wait for ZAP's existing passive queue before importing, run:

```powershell
python -m src.pilot.zap.evidence --wait-passive-seconds 30
```

The wait is bounded to 1–300 seconds and covers only the queue polling, not the
entire import. If the queue times out or is nonempty at the end of the import,
the previous snapshot is retained. Press Ctrl+C before publication to cancel
the import (exit code 130). This does not stop or change anything in ZAP.

Both configured origins use literal `127.0.0.1` with explicit ports.
Redirects are rejected. The importer never contacts the target and retains
only URLs and alerts on its exact origin. The passive queue count is a
session-wide reading at import time. An alert's `evidence_ref` points to its
row in the saved JSON snapshot. Discovered URLs do not count as tested
endpoints, and imported alerts always need independent validation.

The report may contain sensitive URLs and evidence. Keep it local and review
it before sharing. WebSec-AI uses its existing file-based report storage;
the lab's MySQL database is untouched.

## Architecture and coverage

- The existing Express lab is launched separately. Its source declares
  storefront routes such as `GET /`, `GET /products`, and `GET /products/:id`,
  and separate account, cart, order, and admin route groups. This is a
  source inventory, not evidence that those endpoints were tested.
- The importer uses only loopback ZAP API views for its version, URLs, alerts,
  and passive queue. It writes one atomic latest
  snapshot. The dashboard and downloads read only that saved snapshot.
- The separate `src.pilot` workflow handles authorization, imported evidence,
  source-snippet scores, correlation, and manual adjudication. It does not infer
  links between web alerts and source locations. The ZAP snapshot by itself
  defines neither tested coverage nor confirmed vulnerabilities.
- **Pilot → Refresh saved evidence** reloads the recorder's latest case and
  the ZAP snapshot without contacting the lab or ZAP. Use the existing case
  command with `--output reports/pilot/latest` to publish a recorded case to
  this view. The phase details describe what was supplied, and the findings
  retain separate scanner evidence, model scores, and manual review results.
- For recorded coverage, `scan_requests.json` needs a matching URL and
  method, an explicit `state: "scanned"`, and a nonempty `evidence_ref` to
  actual request evidence. An alert can remain in findings without making
  its endpoint tested. Legacy endpoint records without a request reference
  are displayed as such and do not contribute to the dashboard's tested count.
- `python -m src.pilot --case <directory> --output <directory> --score --device cpu`
  uses the existing classifier for authorized `snippets.json` input. It checks
  the checkpoint hash against the threshold binding before loading weights.
  If a later fine-tune changes the checkpoint, use the matching checkpoint and
  validation artifacts; the old threshold is not automatically rebound.
