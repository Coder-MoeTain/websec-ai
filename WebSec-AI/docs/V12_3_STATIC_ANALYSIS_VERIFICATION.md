# V12.3 static analysis verification — Windows, December 10, 2026

**VERIFIED:** actual CodeQL and Semgrep execution on deterministic, inert
source fixtures, the real missing-CodeQL path, and offline assessment import.
These are marker observations, not vulnerability confirmations, coverage
claims, or a performance SLA. No fixture code was executed.

## CodeQL 2.27.6

The harness used the V12.2 Windows bundle already unpacked under
`logs/cq122-f0f8/codeql`. It prepended that directory only to child
processes' `PATH` and isolated the CodeQL/Java home and temporary directories.
The version command confirmed **2.27.6** (build
`94ad80683a0316b5828a349df81edfda8805d15a`); there was no persistent install
or `PATH` change. The adapter ran the checked-in Python
[marker query](../tests/fixtures/codeql/marker.ql) with the bundled libraries and
`--no-download`; it did not build project code.

- **Available:** adapter exit **0**, **24.140 s** wall; version probe
  **0.594 s**, database creation **8.453 s**, analysis **14.844 s**, each
  exit **0**. The two-line database was finalized with Python and
  `buildMode: none`. The original SARIF 2.1.0 produced **one** observation
  and **zero** import errors: `websec/v12-fixture-marker`, `local file.py:1`,
  low severity, no CWE or dataflow.
- **Provenance:** the worker retained
  `codeql-ybhjk8_5/results.sarif#/runs/0/results/0`, SHA-256 of the static
  input, and the source revision. It published one `needs_validation`
  triage entry (`confirmed: false`) and no warnings. Raw SARIF SHA-256:
  `f8c62a083edad1e0e0178576be57e03820de671f3d981d79200e94ccc3bb4923`.
  Query entry SHA-256:
  `090c6dfde715795ac41387155be209ea2fa07a4ba512482a03746211dd374c26`.
- **Missing CLI:** on the ordinary process `PATH`, no executable resolved.
  The adapter exited **1** in **0.266 s** with `unavailable`, null version
  and no observations or work directory. Its reason was
  `CodeQL CLI is not installed, so no CodeQL database was built.` The
  successful worker job reported `NOT_AVAILABLE`, zero static observations
  or findings, and `A static analyzer artifact did not report a complete run.`

Artifacts are in `logs/v123-static-evidence-b971/codeql-live-verified/` and
`logs/v123-static-evidence-b971/codeql-missing-verified/`: each contains the
adapter JSON, separate stage timings, subprocess output, and a persisted
assessment report. The live run additionally preserves its finalized
database, `create.log`, `analyze.log`, and original `results.sarif` under
`runs/codeql-ybhjk8_5/`.

## Semgrep 1.189.0

Both runs used [the configured defensive rules](../config/semgrep/defensive.yaml), SHA-256
`a8dfbe6a9a6665b7f557d10673ab534a24b303c354f0991`, with metrics and version
checks disabled for scans. A nested marker matches the defensive
`websec-python-disabled-tls-verification` rule in a function that was never
called. The other files contained only the negative control (verification
enabled). Inputs were generated deterministically and hashed. The live scan
used a byte-verified temporary copy outside the repository so Git's
`logs/` ignore did not exclude the fixture.

- **2 files:** adapter exit **0**, `recorded`, **8.078 s** wall,
  **3.641 s** analyzer stage; **1** observation, **0** errors, at
  `nested/marker.py:5`. A second direct invocation preserved raw JSON and
  verified **2** scanned files, the same observation, and no errors
  (**3.719 s** wall, exit **0**).
- **1,000 files:** adapter exit **0**, `recorded`, **8.906 s** wall,
  **5.219 s** analyzer stage; **1** observation, **0** errors, at
  `group_09/fixture_0999.py:5`. A second direct invocation preserved raw
  JSON and verified **1,000** scanned files, the same observation, and no
  errors (**5.344 s** wall, exit **0**).
- Both findings used the exact returned ID
  `config.semgrep.websec-python-disabled-tls-verification`, `CWE-295`,
  severity `WARNING` and confidence `HIGH`. The worker stored each
  artifact hash and source evidence reference, emitted no warnings, and
  reported `needs_validation` with `confirmed: false`.

`logs/v123-static-evidence-b971/semgrep-small-verified/` and
`logs/v123-static-evidence-b971/semgrep-1000-verified/` contain `inputs.json`
with fixture hashes, `raw.json`, adapter `artifact.json`, process timing and
output, and `assessment-report.json`.

### Reproduced Windows path defect

Before the fix, the real two-file analyzer recorded `nested\marker.py`,
but passive submission exited **1** with `Static observation path must
be relative to the source root.` The Semgrep adapter now serializes the
resolved, repository-relative path with `/` separators, including in its
fallback evidence reference. Source containment and validation requirements
were not relaxed. Before-fix evidence is preserved in
`logs/v123-static-evidence-b971/semgrep-portable-before-fix/`. No prior
artifact was rewritten; previously rejected nested Windows artifacts can
be regenerated with the corrected adapter.
