# Phase 15 production boundary

## Separation

| Gate | Value | Source |
| --- | --- | --- |
| research_ready | true | `reports/research/RESEARCH_READINESS.md` (lab agentic research only) |
| production_ready | false | `reports/production/PRODUCTION_READINESS.md` |
| lab_operations_ready | true | production audit |

Human kappa and multi-domain LIVE were skipped for the research gate. They remain blockers for production.

## Passive vs active

- Default research loop is passive / evidence-grounded.
- Live scanners, when enabled, stay pinned to `http://127.0.0.1:3000` by `research/lab_scope.py`.
- Always-denied tools remain `sqlmap`, `dalfox`, `ffuf`, `katana`.
- `offensive_lab_v1` stays opt-in and is outside the frozen passive claim.
- Production mode forces live scan and live infer off.

## Phase 15 actions

This phase did not enable internet-wide scanning, did not change authorization, and did not bind the console to a public address.

## Residual risks

- Findings are never auto-confirmed, but human confirmation has not occurred.
- Loopback aliases and other ports remain denied; this audit did not re-run the full containment test suite.
