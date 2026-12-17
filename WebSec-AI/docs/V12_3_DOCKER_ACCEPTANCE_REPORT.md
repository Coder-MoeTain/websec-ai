# V12.3 Docker acceptance — December 10, 2026

**Passed:** a clean CPU console and passive-worker Compose build and acceptance run on Windows. The run started at `09:43:38Z`, finished at `09:51:22Z`, and the build-through-cleanup command exited `0` in 462.9 s. This run verified the CPU profile; it did not build or test the GPU Compose profile.

## Environment and reproduce

- Docker Desktop `4.54.0 (212467)`, Docker client `29.1.2` (Windows/amd64), Engine `29.1.2` (Linux/amd64), context `desktop-linux`, Compose `v2.40.3-desktop.1`.
- The isolated project's name was `websec-accept-d6401d0b10`. `docker compose build --no-cache --pull` rebuilt the application layers; the resolved Python base was `python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64`. The console build's `pip check` reported no broken requirements.
- Built CPU image: `websec-accept-d6401d0b10-websec-cpu:latest` (`sha256:1698579847cf41dcff0da7b82918697853ba65b9b98c648c82bb420d65f77007`), with PyTorch `2.15.0+cpu`.
- The same Compose-built worker image passed five opt-in fault tests. Its retained tag is `websec-v123-worker-acceptance:local` (`sha256:e7c475a0a102827a209f149420898115fafc2560dc12218d2a1d7d545e30f70e`); it is available for the full regression on this Docker host.

```powershell
python tests/docker_acceptance.py --clean-build --worker-image websec-v123-worker-acceptance:local
$env:WEBSEC_DOCKER_WORKER_IMAGE = 'websec-v123-worker-acceptance:local'
```

## Runtime evidence

1. Both containers became healthy. Docker inspection before and after replacement showed the worker's network mode and only network attachment were `none`, with no published ports. It ran as `websec` on a read-only root filesystem with all capabilities dropped and `no-new-privileges`. Its sole mount was the run's local state volume, `websec-accept-d6401d0b10_passive-state`. The console was on the project's own bridge with one loopback-only random publication (`127.0.0.1:32789` initially). Its four host binds pointed to the disposable test directory, not the repository's live data, model, report or configuration directories. The console itself was not network-disabled.
2. The console served liveness, readiness, writable-storage and passive-worker health, the sign-in form and static assets. Model health correctly degraded with no weights mounted. A CPU tensor operation passed; the worker did not contain PyTorch. The API rejected unauthenticated access, accepted the ephemeral token via session sign-in, and rejected access again after logout. A synthetic imported JSON record reached `succeeded` and returned a redacted report with `tested_endpoints: null`. The marker and token were absent from the checked logs. Requests went to the local test console only; the captured URL was inert data.
3. Both `websec-cpu` and `passive-worker` opened SQLite `3.40.1` with schema `2`, `journal_mode=wal`, `foreign_keys=1`, no foreign-key violations and `integrity_check=ok`. An attempted orphan audit insert through each service's application connection failed with `SQLITE_CONSTRAINT_FOREIGNKEY`; the probe was rolled back. The DB directory and file belonged to UID `10001`, with modes `0700` and `0600`. The real worker CLI backed up the mounted live DB, restored to a fresh path, and reported `not_seen` for the restored copy's worker heartbeat.
4. The worker stopped gracefully with exit code `0`. Compose then force-recreated both services: CPU `ba479140deae → 8430d33bb9a1`, worker `287799d9fa58 → 76096cbd4558` (Docker event IDs, shortened). Using the same named volume, both became healthy and the API returned the exact same saved report.
5. Cleanup removed and verified the absence of the project's containers, network and state volume. The host bind directory was temporary; local built images were retained. The existing V12.2 soak containers were still running afterward with their same IDs (`2ac3ac467e97`, `6603796df768`, `0c82d608bc6a`); none was stopped or removed. No production changes, target traffic, attack, scanning, or replay occurred. Build-time downloads were dependency/base-image fetches.

See the [worker and database verification](V12_3_WORKER_AND_DATABASE_VERIFICATION.md) for fault-test results, and the [disaster recovery report](V12_3_DISASTER_RECOVERY_REPORT.md) for the encrypted local restore and off-host blocker.

A second CPU run after the report-format fixes (`python tests/docker_acceptance.py
--console cpu`, cached build layers, new project and volume) also passed. It
finished build-through-cleanup in **30.945 s**, independently verified the same
report across both container replacements, and removed the scoped resources.
