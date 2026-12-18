# Test results

Recorded: 2026-12-09. These are the results of the commands that were run. Earlier audit numbers in `reports/production/historical/audit_20261130/TEST_RESULTS.md` are not this run.

## Full suite

`python -m pytest tests --tb=line -q --junitxml` and coverage of `src`.

- Tests: 200
- Failures: 0
- Errors: 0
- Skipped: 0
- Duration: 140.27 seconds
- Statement coverage: 5812 of 8822 (65.88 percent)

The first full-suite attempt failed four tests. Those failures were fixed and the suite above was run again:

- `test_checkpoint_reloads_the_saved_state` crashed because checkpoint save assumed every module had an encoder. Save now records hidden size from the encoder config or from a rank-2 parameter.
- `test_live_threshold_artifact_matches_current_lineage` saw a missing threshold file because `tests/test_pipeline.py` assigned `src.paths.REPORTS_DIR` for the rest of the process. The pipeline fixture now uses monkeypatch and restores the paths.
- The two tree-sitter tests reported parser `unavailable` because the declared grammar packages were not installed. `tree-sitter-python==0.23.6`, `tree-sitter-java==0.23.5`, `tree-sitter-javascript==0.23.1`, and `tree-sitter-php==0.23.11` were installed from `requirements.txt`. The tests then parsed real grammars.

## End-to-end workflows

All tests in `tests/test_e2e_workflows.py` passed, including:

- Application lifespan and `/health/live`.
- CPU device selection.
- Dataset summary from the real reports.
- JSON and CSV experiment export, with viewer denied.
- Stop of a real `subprocess.Popen` sleep process.
- `verify_checkpoint()` on `models/finetuned/_retired_codebert_vuln/best.pt` with status ok.
- `load_for_inference` and `predict_label` on that checkpoint at threshold 0.35.
- One optimizer step of `train()` on a two-row temporary split, freeze-encoder, CPU. Production `best.pt` mtime was unchanged.
- `evaluate()` on two temporary records with the real checkpoint, explicit threshold 0.35, and windows skipped. The frozen-encoder head was `not_run` because its training-config hash does not match. Production `reports/evaluation_results.json` bytes were unchanged. Leave-one-language-out planning was stubbed so research splits were not rewritten.

## Browser

The console was started with `python -m src.web --host 127.0.0.1 --port 8777`. Port 8765 was already occupied, so it was not reused.

Observed: theme script loaded, session login, dataset counts 1978 / 443 / 454 / 5740, detect result vulnerable at 87.8 percent in 705.9 ms, theme toggle, logout. The checkpoint label on the page was `best.pt`, not an absolute path.

## Docker

`docker version` failed to reach `dockerDesktopLinuxEngine`. The CPU image was not built and the container healthcheck did not run. Status: BLOCKED.

## Research artifacts

Smoke tests wrote checkpoints, truncation reports, and evaluation output under temporary directories. The production checkpoint size remained 498,659,456 bytes and its mtime stayed at the pre-run value checked before the suite. Historical Juliet reports were not deleted.
