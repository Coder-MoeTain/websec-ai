# V11 research console: deployment and recovery

This deployment runs the research console and reads local evidence. It does not deploy a scan worker or a database.

## Local Windows

1. Use the existing virtual environment, data, and model directory.
2. Start the console: `.\.venv\Scripts\python.exe -m src.web --host 127.0.0.1 --port 8788`.
3. Open `http://127.0.0.1:8788/`. Use **Model** for the bound operating point, **Evaluate** for held-out results, and **Pilot** for recorded evidence. Use the existing authorization settings for any shared instance.
4. See the [lab setup and read-only import guide](../src/pilot/zap/README.md) for the separately managed local lab and saved ZAP evidence.

## Local Docker Compose

Start a Docker daemon, inject `WEBSEC_API_TOKEN` through the process environment, and run `docker compose --profile cpu up --build websec-cpu`. Use `WEBSEC_HOST_PORT` if port 8765 is already occupied. The listener is published on host loopback only; authenticated requests can reach it through the container interface. `/health/live` checks the process; `/health/ready` and `/health/model` provide additional context. Do not expose this Compose configuration directly to the network.

For the local `websec-research` Compose project on Windows with Docker Desktop
and NVIDIA GPU passthrough, build the GPU image using the same project name:
`docker compose -p websec-research --profile gpu build websec-gpu`.
Keep `WEBSEC_API_TOKEN` in the process environment when running Compose.
Once the current training or evaluation finishes, run
`.\scripts\switch_research_to_gpu.ps1`. It uses the running CPU console's
port and authentication settings, verifies CUDA after the switch, and does
not start training. Then select **cuda** on the **Train** page. Do not run
both console profiles against the same model and reports directories.
An explicit CUDA training request fails if CUDA is unavailable. Use **auto**
only when falling back to CPU is acceptable.

## Backup, upgrade, and rollback

- Stop application writes and background training/evaluation jobs before snapshotting `data`, `models`, `reports`, and `config`. Keep authenticated evidence separate from public artifacts, and back up deployment secrets separately using the operator's secret store.
- Verify SHA-256 digests for the saved weights, split manifest, validation split, and threshold. Keep these artifacts together; restoring only the older threshold against new weights leaves inference blocked.
- Confirm backup restoration in a separate workspace before upgrading. Keep the previous image/configuration and complete matching artifact set. To roll back, stop the upgraded instance and restore that set, restart, and verify liveness, model binding, and one authorized inference request. No database migration or database recovery is included in this increment.

## Reproduce the December 10 result

From the repository root with the virtual environment active:

```powershell
$sha = '88be9ab1defade4c3e5261333a8dc807a8e061c0476c16e1936ababa3e380197'
$env:OMP_NUM_THREADS = '1'
$env:MKL_NUM_THREADS = '1'
python -m src.training.threshold_calibration --device cuda --expected-sha256 $sha
python -m src.training.evaluate --device cuda --expected-sha256 $sha --protocol in_domain --skip-windows --require-checkpoint
python -m src.packaging.checkpoint_export --destination "reports/evaluation/model_versions/codebert-binary-$sha"
```

The thread settings are a Windows workaround used during verification, not a confirmed native PyTorch fix. Use `--device cpu` when CUDA is unavailable and record the actual device. The checkpoint export command above writes provenance only. It does not include weights.

For a narrow local static analysis of WebSec-AI's Python code:

```powershell
python -m src.pilot.static_analysis --repository src --rules config/semgrep/defensive.yaml --output reports/pilot/v11-semgrep.json
```

Local rules and a successful exit do not establish comprehensive coverage. The results are scanner observations that still require review.

## CodeQL local source analysis

Put a recent CodeQL CLI on `PATH` with the required query packs already
installed. Choose a trusted local `.ql` or `.qls` file and a revision identifier
that describes the source snapshot. The adapter does not download packs or
execute a project build. Supported languages are Python, JavaScript/TypeScript,
and Ruby.

```powershell
python -m src.pilot.static_analysis codeql --repository src --language python `
  --suite 'C:\path\to\local-suite.qls' --work-dir reports\pilot\codeql `
  --commit '<source-revision>' --output reports\pilot\codeql\static_analysis.json
```

Each attempt has a separate run directory with the database, phase logs,
and the original SARIF when produced. Keep that directory with the JSON
evidence: finding references are relative to `--work-dir`. Only a `recorded`
result can be supplied as `static_analysis.json` to the Pilot recorder.
Keep the database and reports private because they may contain source.

To run the optional real CLI integration test, set `WEBSEC_CODEQL_TEST_SUITE`
to a preinstalled Python query suite, then run `pytest tests/test_pilot_codeql.py`.
Without the CLI and suite the real-tool test is skipped.
