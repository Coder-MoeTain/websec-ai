# V12.3 worker and database verification — December 10, 2026

Passed: **34 host tests and 5 real Docker worker tests**, with no skips in those selections. Faults and restores used fresh queues and synthetic offline evidence only. No target traffic, attack, scanning, replay, production state, or V12.2 soak resources were involved. The Compose replacement and encrypted restore results are recorded separately.

## What passed

- **Schema and concurrent migrations:** a v1 database retained legacy job/report and audit history after migrating to v2, with old token fragments redacted. Two distinct openers forced to observe v1 before either could migrate both succeeded without duplicate migration columns or audit events. A fresh third opener read the same schema/history. A newer unsupported schema remained unmodified. Audit update/delete triggers rejected edits.
- **WAL and transaction recovery:** an existing reader retained its old view while a writer committed and an online SQLite backup captured the new report. A restore preserved report and audit and removed the stale heartbeat; a corrupt snapshot or existing destination could not be published over. SQLite publication and its audit event rolled back together on forced write failure. Simulated `SQLITE_FULL` did not publish a partial result, and the same claim recovered after lease expiry and capacity return.
- **Claims and process failures:** duplicate concurrent claims did not publish twice; two real local workers drained distinct jobs from a shared file. Killing the local process after claim recovered the original evidence with the expected requeue/audit history. An expired or replaced owner could not publish; the persisted retry limit remained enforced after reopen.
- **Cancel and duplicate submission:** queued cancellation prevented a claim; local and container in-flight cancellation fenced a late report without stopping the pure callback. The container returned the completed callback output after cancellation but persisted one cancelled job, no result and only `submitted → claimed → cancelled`. Resubmitting the same idempotency key returned the original cancelled job ID; the existing host tests also verified actor scope, atomic concurrent duplicate submissions and rejection of changed content.
- **Real Linux container faults:** SIGTERM delivered during processing drained the job and exited `0`. A bounded 48 MiB test cgroup actually OOM-killed the worker (`137`, Docker `OOMKilled=true`); the abandoned claim resumed from the same disposable volume after lease expiry. Separate SIGKILLs (`137`, `OOMKilled=false`) at import and worker commit boundaries produced no partial import and no duplicate publication. The restarted worker recovered the report at attempt 2, preserving the HAR input digest and evidence reference. Backup/restore artifacts were owned by UID `10001`, files were `0600` in a `0700` directory, and UID `10002` could not read them.

## Reproduce

On the Windows repository root, use Python 3.12.10 and the worker image from the clean Compose build:

```powershell
python -m pytest -o addopts= -q -rs tests/test_passive_jobs.py tests/test_v121_operations.py tests/test_v122_recovery_security.py -k 'not test_killed_offline_import_and_worker_resume_without_duplicate_publication and not test_linux_backup_and_restore_are_private_to_runtime_uid and not test_container_cancellation_fences_inflight_publication_and_duplicate_submission'
$env:WEBSEC_DOCKER_WORKER_IMAGE = 'websec-v123-worker-acceptance:local'
python -m pytest -o addopts= -q -rs tests/test_v121_docker_drain.py tests/test_v122_recovery_security.py::test_killed_offline_import_and_worker_resume_without_duplicate_publication tests/test_v122_recovery_security.py::test_container_cancellation_fences_inflight_publication_and_duplicate_submission tests/test_v122_recovery_security.py::test_linux_backup_and_restore_are_private_to_runtime_uid
```

The host selection passed in 37.32 s and the container selection in 36.82 s. The Linux/amd64 worker image ID is `sha256:e7c475a0a102827a209f149420898115fafc2560dc12218d2a1d7d545e30f70e`. Docker fault tests created unique disposable containers/volumes and ran with `--network none` and a read-only root. Changes were confined to focused test coverage and instrumentation; no application defect was demonstrated or fixed in these checks.

See the [Compose acceptance report](V12_3_DOCKER_ACCEPTANCE_REPORT.md) for running-console/worker database PRAGMAs and container replacement, and the [disaster recovery report](V12_3_DISASTER_RECOVERY_REPORT.md) for the encrypted restore and off-host blocker.
