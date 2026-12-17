# Final production audit

Audited: 2026-12-09.

Production ready: **False**

The 2026-11-30 audit is preserved at `reports/production/historical/audit_20261130/FINAL_PRODUCTION_AUDIT.md` and is not the current decision.

## Gate summary

- A_application_security: PASS
- B_reliability: PARTIAL
- C_model_integrity: PARTIAL
- D_dataset_integrity: PASS
- E_research_validity: PASS
- F_deployment: BLOCKED

## Why the release is held

The container image was not built, so the deployment healthcheck has no result. One hundred fifty functions had no executed statement, and three hundred thirty-one functions still have uncovered statements. Those rows are listed in `FUNCTION_VERIFICATION_MATRIX.json`.

The selected checkpoint and the 0.35 threshold were verified against the files on disk. The threshold was not retuned. The frozen-encoder head remains a different training configuration and is not scored as the current model.

## What passed

Security negative tests, checkpoint rejection tests, threshold boundary tests, Juliet lineage tests, the 200-test suite, real checkpoint verification, real CPU inference, a one-step CPU training smoke, a two-record evaluation smoke, a real process stop, export authorization, and a browser session on the loopback console.
