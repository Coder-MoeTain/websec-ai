# VulnShop Lab evidence integration — verification

This is the pre-V11 Pilot record. See [V11 audit and validation](../../../docs/V11-AUDIT.md)
for the subsequent December 10 checkpoint calibration and current status.

## What works

- The existing lab was started with `npm start`. Its homepage identified
  itself as VulnShop Lab and returned HTTP 200 on `127.0.0.1:3000`. The
  listener was bound to `127.0.0.1`; this check does not establish outbound
  network isolation.
- The read-only importer validates the configured loopback origins, rejects
  redirects and out-of-scope evidence, and saves an atomic JSON snapshot.
  The Pilot tab displays existing session data and serves download attachments
  in JSON, HTML, and Markdown. Browser verification covered the empty state
  and the populated UI using a temporary fixture; no fixture was persisted.
- Evidence exports distinguish scanner alerts, model predictions, and manual
  confirmation. A snapshot provides no tested endpoint count. ZAP alert and
  message identifiers, when supplied, are retained as evidence references.
- Pilot model initialization validates the checkpoint/threshold binding
  before loading weights. The Model view now shows the rejection and both
  checkpoint hashes when they differ.
- The Pilot dashboard shows phase details, endpoint method and state,
  separate DAST/static/model evidence, reviewer outcomes, and adjudicated
  metrics. Coverage counts only completed requests with recorded evidence
  references. Older records without a request reference are shown as legacy
  and excluded from the tested count. The refresh button reads saved data.

## Validation results

- Focused evidence, model, and dashboard tests: **34 passed**.
- Full suite: **227 passed, 2 failed**. The previously existing
  `test_real_detection_uses_bound_threshold` and
  `test_live_threshold_artifact_matches_current_lineage` both rejected the
  current checkpoint/threshold pairing.
- The current `best.pt` begins with SHA-256 `88be9ab1`, while the stored
  threshold `0.35` is bound to `dbdb28ee`. The actual pilot preflight
  returned `checkpoint_hash_mismatch`. No model predictions were produced
  with this pairing, and neither artifact was changed. None of the four
  local `.pt` files matched the saved threshold binding.
- Browser verification exercised refresh with the real saved case, then
  a one-request UI fixture to verify tested coverage, false-positive review,
  escaped evidence, and adjudicated metrics. The real case was restored;
  no fixture was persisted.
- Standalone real checkpoint verification passed. Isolated CPU model
  construction completed but emitted Windows access-violation diagnostics
  in PyTorch `load_state_dict`. Two single-thread CPU reruns completed without
  those diagnostics, including a fresh process with `OMP_NUM_THREADS=1` and
  `MKL_NUM_THREADS=1`. This is a scoped workaround, not a confirmed native
  root-cause fix. CUDA inference was not tested.

## Incomplete or untested

- The local ZAP API was unreachable at `127.0.0.1:8090`. No live alert
  import, passive scan, or real assessment report was verified.
- Active scan orchestration, crawling, cancellation, and exploit-reproduction
  tests were not implemented. The dashboard reads saved evidence.
- The offline pilot retains its existing static/AI matching and manual
  adjudication. Correlation between live ZAP findings and retired binary classifier scores
  was not tested; the snapshot does not assign alerts to source files.
- The lab inventory in the [setup guide](README.md) is source-derived.
  No vulnerabilities were demonstrated and no live endpoints were marked tested.

Release status: **experimental**.
