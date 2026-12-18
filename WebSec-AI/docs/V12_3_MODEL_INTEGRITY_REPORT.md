# V12.3 model integrity — December 10, 2026

**Passed:** the pinned model's artifact identity, the existing validation-only `0.45` threshold binding, held-out report lineage, and the bounded CPU/CUDA comparison. This does not qualify the Windows runtime: [native production model scoring remains on hold](V12_3_WINDOWS_NATIVE_DIAGNOSTICS.md).

## What matched

- Fresh SHA-256 of `models/finetuned/_retired_codebert_vuln/best.pt`: `88be9ab1defade4c3e5261333a8dc807a8e061c0476c16e1936ababa3e380197`; size `498,659,840` bytes. Both standalone workers verified the pinned bytes before loading. A separate uncached digest and size check after those runs agreed with the December 10 `CHECKPOINT_MANIFEST.json`. The manifest package contains metadata, not weights.
- The runtime verifier accepted the trusted local legacy PyTorch checkpoint: epoch 2, two labels (`0` secure, `1` vulnerable), hidden size 768, `pooler_output`, and a configured input limit of 256 tokens. The stored training-selection macro F1 is `0.5857642435936934`. The checkpoint has no embedded training job ID; the matching historical epoch and metric are corroboration, not an attested job association.
- The active effective training config matched the archived snapshot and the checkpoint reproducibility digest (`9abeb5aa6183c82be3552c7fb738a7320dfa77dec2a298b91b251307ee664bbf`). The local retired binary classifier manifest records `RETIRED_CODEBERT_BASE` revision `3b0952feddeffad0063f274080e3c23d75e7eb39`; the manifest's own bytes matched the training record. Fresh hashes and sizes for runtime inputs `config.json`, `vocab.json`, `merges.txt`, `tokenizer_config.json`, and `special_tokens_map.json` matched the manifest, checkpoint binding, and evaluation identity. The RoBERTa base config reports hidden size 768, vocabulary 50,265, and 514 position embeddings. Download caches and unused base weight formats were not rehashed; inference instantiates the encoder from config and applies the verified fine-tuned state dict.
- The current dataset manifest matched its archived bytes (`a08f916c4c730b031afb12496d4654f0d72fddeb07a3e8c4cad79d1a1f2f5b0b`). Fresh validation and held-out test bytes matched the respective manifest entries, with 443 and 454 rows and disjoint sample IDs. The live and archived threshold and calibration artifacts were byte-identical. The source-only operating point remains `p(vulnerable) >= 0.45`, selected by maximum validation F1. The archived validation F1 at this point was `0.6884` (recall `0.8837`).
- The existing held-out evaluation `eval-20261210T043434Z-41a6d93f` matched the live checkpoint, test split, tokenizer, config, and threshold. The latest and archived evaluation JSONs have different file hashes because the evaluator adds output links to `artifacts` after writing the archive; all other decoded fields matched. The test matched saved predictions to the held-out sample IDs and labels in order and recomputed summary metrics from the saved probabilities. No held-out inference, recalibration, or training was rerun.

The historical held-out result at `0.45` was accuracy `0.6256`, macro F1 `0.5874`, vulnerable-class precision `0.6152`, recall `0.8474`, false-positive rate `0.6439`, ROC AUC `0.6939`, and average precision `0.7329` (73 TN, 132 FP, 38 FN, 211 TP). The test split included 46 synthetic records. These figures describe that evaluation only; a positive model label does not confirm a vulnerability.

## Fresh runtime and failure checks

The isolated diagnostic scored the same two short local Python functions in three iterations per device: six single forwards and three two-item batches per device. It verified finite normalized binary probabilities, the bound threshold, and single/batch and repeat agreement within `1e-5` absolute. The additional CPU/CUDA test used the same `1e-5` absolute tolerance, no relative tolerance, and required exact label agreement. Across all 18 cross-device probability comparisons the largest delta was `5.960464477539063e-08`. CPU produced `[0.66856849193573, 0.6744377017021179]`, CUDA `[0.6685685515403748, 0.6744377017021179]`, both labeled `[1, 1]`. CUDA ran on the RTX 5080 without a CPU fallback. These are smoke-test probabilities, not accuracy or performance estimates.

Both standalone children completed, released the predictor, reached `atexit`, and exited 0 without timeout. The matrix itself returned **2** because both default workers emitted native access-violation diagnostics. See the [separate Windows disposition](V12_3_WINDOWS_NATIVE_DIAGNOSTICS.md).

The focused suite returned **28 passed, 1 skipped, 1 warning** (8.90 s). The existing opt-in pytest real-model wrapper was skipped; the real workload ran in the standalone matrix and under the native tracer. The warning was scikit-learn's expected single-class warning in an existing grouped-metrics fixture. Fail-closed cases covered missing weights, a hash mismatch before pickle deserialization, a path outside the trusted roots, incompatible classifier shape, changed base config before loading, stale or unbound thresholds, and altered split bytes. The new acceptance test exercised the real predictor entry point with a temporary missing, corrupt, or validation-mismatched binding and a sentinel that failed if execution reached weight verification. No negative test modified a real model or its artifacts.

## Evidence and rerun

Machine-readable evidence: [`reports/v12_3/model_integrity.json`](../reports/v12_3/model_integrity.json). Raw local evidence: `logs/v12.3-model-20261210-161307/standalone/` (`summary.json`, process logs, and per-scenario checkpoint verification), plus `focused-pytest.xml` in the run root. Raw runtime logs are local and git-ignored.

Run in PowerShell from the repository root using the existing `.venv`; use a new output directory. Exit `2` from the standalone diagnostic means it observed a native incident, even if the separate probability checks pass.

```powershell
$python = '.\.venv\Scripts\python.exe'
$run = "logs/v12.3-model-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
& $python -m scripts.diagnose_model_runtime --output "$run/standalone" `
    --runner isolated --profile default --device cpu --device cuda --repeats 3 --timeout 90
$env:WEBSEC_V123_MODEL_DIAGNOSTICS = "$run/standalone"
$env:HF_HUB_OFFLINE = '1'
$env:TRANSFORMERS_OFFLINE = '1'
& $python -X faulthandler -m pytest -o 'addopts=' -q -s --junitxml="$run/focused-pytest.xml" `
    tests/test_v123_model_acceptance.py tests/test_checkpoint_integrity.py `
    tests/test_threshold_consistency.py tests/test_pilot_model_preflight.py `
    tests/test_model_runtime_diagnostic.py tests/test_pilot.py::test_missing_checkpoint_is_an_error
```

No artifact or threshold edits, dependency changes, active scanning, attack probes, target traffic, or network downloads were part of this verification.
