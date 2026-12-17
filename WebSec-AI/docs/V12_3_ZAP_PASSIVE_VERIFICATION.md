# V12.3 ZAP passive verification — Windows, December 10, 2026

**VERIFIED — real ZAP passive analysis of a synthetic offline HAR.**
**BLOCKED — REVIEWED VULNSHOP ZAP SESSION NOT AVAILABLE**

## Real offline acceptance

`python -m tests.zap_container_acceptance --offline-har` exited **0** in
**74.619277 s** wall time. It used the local ZAP image pinned at
`sha256:e9421ba95e28b0a901738be36ef3bc5697844185b839e1ae12ff1089a85821bc`
and the local Python relay image ID
`sha256:7ad86bfa886cd813d92f8a6cca2a2e6dffe74550fa59ec86692b3bec5e4de605`.
The disposable container used `--network none`, published no ports, and
mounted the checked-in fixture read-only. No target traffic, replay, spider,
or active scan ran. The only import was into that disposable daemon, with
`sendRequests=false`; its acceptance harness removed the container on exit.

- ZAP **2.17.1** rejected the version view without API authentication.
  The authenticated collector used only `version`, `urls`, `alerts` and
  `recordsToScan` GET views. The daemon was empty before import and the
  passive queue finished at **0**.
- The fixture contained three stored responses (timestamps
  `2026-01-02T03:04:05.000Z`, `03:04:06.000Z`, `03:04:07.000Z`). Message
  views verified their headers and bodies against the fixture, including
  the repeated in-scope response. Collection time was separately recorded
  as `2026-12-10T09:44:04.203062+00:00`.
- The collector returned **2** in-scope sites-tree URLs (`/offline` and
  `/offline/guide.html`) and **4** in-scope alerts, one per rule on the
  latter URL. A second fixture origin independently produced four alerts
  but was excluded by exact-origin filtering. Two reads gave the same
  normalized snapshot digest.
- Alert references `10020-1` and `10038-1` were Medium, with empty evidence;
  `10036-2` and `10021` were Low, with `ExampleDocs/1.0` and empty evidence,
  respectively. Recorded message IDs were `1`, `4`, `1`, `4`. All four were
  positively identified as passive (`sourceid=3`), retained `#/alerts/0`
  through `#/alerts/3` provenance, and remained `needs_validation`.

The [fixture](../tests/fixtures/zap/offline-headers.har) SHA-256 is
`7e6ebee80c9d344af18c032eb457f4325340628e41cc10cc0ba5846b8a5d3a67`.
Results and timing are preserved in `logs/v123-zap-passive-ca82/` as
`offline-har.stdout.json`, `offline-har.stderr.log`, and
`offline-har.timing.json`. The fixture proves the passive import and
read-only collection path, not lab coverage or confirmed findings.

## Reviewed existing session gate

All three process settings were absent: `WEBSEC_ZAP_API_URL`,
`WEBSEC_ZAP_LAB_URL`, and `WEBSEC_ZAP_API_KEY`. The existing
`python -m tests.zap_reviewed_session_acceptance` harness exited **1** in
**2.059229 s**, before constructing a collector or making requests, with:

> Set the three WEBSEC_ZAP settings for the reviewed loopback session.

`logs/v123-zap-passive-ca82/reviewed-session.status.json` records the exact
`BLOCKED` status and blocker, alongside the command's stdout/stderr logs.
An operator must supply and review a quiescent, nonempty captured session
in a loopback-only ZAP instance to clear this gate. No lab contact was
attempted, and the synthetic HAR did not satisfy the gate.
