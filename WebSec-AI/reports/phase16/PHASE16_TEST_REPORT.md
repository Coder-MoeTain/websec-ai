# Phase 16 test report

## Human Validation backend

Command:

```powershell
& "C:\Program Files\Python312\python.exe" -m pytest --import-mode=importlib tests/test_human_validation_v1.py -q --tb=short
```

Result: **13 passed**.

Covered:

- unauthenticated 401
- viewer without assignment
- analyst cannot read agreement
- import counts and sealed-gold denial
- reviewer isolation and blinded payload
- duplicate/immutable submission
- same user cannot hold both slots
- case hash mismatch
- agreement withheld until both locked; adjudication preserves original reviews
- export permissions and no model-prediction field
- Kappa edge cases
- Phase 5 and independent payloads hide keys
- rationale required

## Frontend

Command: `npm test` in `src/web/command_center`

Result: **30 passed** (28 existing Command Center tests + 2 Human Validation tests).

Covered: dashboard totals from API mock, blinded workspace, form validation, submission confirmation.

## Browser verification

Opened `http://127.0.0.1:8765/command-center/human-validation/`.

Observed:

- Nav item Human Validation
- Live totals: 3 projects, 236 cases, 0 completed reviews
- Project cards for all three workflows with database status
- VulnShop project detail with manifest hash and 20 unreviewed cases
- VS01 workspace with source evidence, decision/confidence/rationale controls
- Unassigned open-admin identity cannot submit

## Full regression suite

Command:

```powershell
& "C:\Program Files\Python312\python.exe" -m pytest --import-mode=importlib -q --tb=line
```

Result: **exit code 1**, **29 failed**.

Failed tests:

- `tests/test_dashboard_integration_fixes.py::test_stale_evaluation_detection`
- `tests/test_e2e_workflows.py::test_export_json_and_csv`
- `tests/test_e2e_workflows.py::test_real_checkpoint_verification`
- `tests/test_e2e_workflows.py::test_real_detection_uses_bound_threshold`
- `tests/test_e2e_workflows.py::test_training_smoke_on_tiny_split`
- `tests/test_e2e_workflows.py::test_evaluation_smoke_scores_tiny_protocol`
- `tests/test_milestones_b_f.py::test_f_eval_scores_lab_gt`
- `tests/test_passive_workflow.py::test_api_ingests_redacted_evidence_then_worker_publishes_reports`
- `tests/test_phase8_12_end_to_end_assessment.py::test_observation_cas_and_graph`
- `tests/test_phase8_9c_recommendation_eval.py::test_safety_suite_passes`
- `tests/test_phase8_9c_recommendation_eval.py::test_run_evaluation_offline_no_gpu`
- `tests/test_phase8_9f_registry_alignment.py::test_phase8_9f_runner_preserves_8_9e_baseline`
- `tests/test_phase8_9g_heldout_eval.py::test_run_evaluation_offline_constraints`
- `tests/test_phase8_activity_log_telemetry_v2.py::test_historical_null_timestamps_preserved`
- `tests/test_phase8_reports_semantics.py::test_findings_bundle_provenance_and_human_only_confirmed`
- `tests/test_phase9_1_integration_wiring.py::test_dry_run_e2e_wiring_chain`
- `tests/test_phase9_3_real_execution_readiness.py::test_nmap_map_is_lab_port_3000_only`
- `tests/test_security_dashboard.py::test_shell_and_dashboard_auth_boundaries`
- `tests/test_security_dashboard.py::test_repository_upload_keeps_auth_and_uses_published_evidence`
- `tests/test_task_8_2_tool_selection.py::test_registry_metadata_consistency`
- `tests/test_task_8_ui_command_center_api.py::test_tools_lynis_prowler_out_of_scope_not_auth_blocked`
- `tests/test_threshold_consistency.py::test_live_threshold_artifact_matches_current_lineage`
- `tests/test_training_epochs.py` (4 cases)
- `tests/test_v121_operations.py::test_api_secret_file_rotation_csrf_idempotency_and_passive_health`
- `tests/test_web.py::test_model_detail_reads_the_completed_finetune`
- `tests/test_zap_evidence.py::test_dashboard_reads_only_saved_snapshot`

Selected failures were re-run after Human Validation tests and reproduced independently of the new HV tests. Examples: missing retired checkpoint, nikto status `IDLE` vs `NOT_INSTALLED`, dashboard HTML missing `data-view="issues"`. Those failures are outside the Human Validation module. The complete suite is therefore **not** marked PASS.

The suite also mutated unrelated report files. Those files were restored with `git checkout`.
