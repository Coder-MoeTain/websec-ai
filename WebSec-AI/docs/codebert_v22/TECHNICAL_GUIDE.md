# CodeBERT V2.2 technical and reproduction guide

The [model registry](../../reports/codebert_v22/model_registry.json) is
the identity record for V2.2, dataset `1.0.0`, and the selected checkpoint.
The [reproducibility manifest](../../reports/codebert_v22/reproducibility_manifest.json)
binds code, configuration, cohorts, all six runs and report bytes.

## Context and advisory output

- **Head:** native 256 or 512 positions, including special tokens. Returns
  the number of omitted content tokens; never treats a truncated suffix
  as assessed.
- **Overlapping file windows:** 25% of nominal window size; mean, maximum,
  and top-three mean reuse the same scores. Offsets are Unicode character
  positions and one-based source lines. Reported ends are exclusive for
  character offsets and inclusive for lines.
- **Function segmentation:** supported Tree-sitter grammars provide names,
  function bounds and line ranges. Embedded or nested functions remain
  within a recognized enclosing function; syntax errors, unknown grammars,
  and source without recognizable functions fall back to file windows.
  Prefixes, suffixes and gaps are covered. Each function receives a
  mean score; file-level gaps aggregate into one additional score.
- **Hybrid:** combines file and function windows. Identical spans and token
  IDs share one entry with multiple roles; partial overlaps split character
  weight across covering windows. The aggregate is one score per source
  record. Windows, functions and their scores are not separate findings.

Only the selected context policy is available for threshold-based research
inference. Experiment aggregation choices are not request overrides. The
probability is positive-class softmax aggregated over the source; the
displayed margin is not a calibrated measure of independent correctness.
The optional source file label is not resolved or fetched. No target traffic
or exploitation is performed.

## Reproduce locally

Use the Linux GPU image and read-only mounts from the PowerShell runner.
The latest application job is not the V2.2 job. Run when no other GPU
training is active.

```powershell
python -m src.evaluation.codebert_v22_data --output reports/codebert_v22/dataset_audit.json
python -m src.evaluation.codebert_v22_data --duplicate-diagnostics-for reports/codebert_v22/dataset_audit.json --output reports/codebert_v22/duplicate_diagnostics.json
.\scripts\run_codebert_v22.ps1 -Phase train
.\scripts\run_codebert_v22.ps1 -Phase evaluate
.\scripts\run_codebert_v22.ps1 -Phase replicate
.\scripts\run_codebert_v22.ps1 -Phase smoke
.\scripts\run_codebert_v22.ps1 -Phase trace
python -m src.evaluation.codebert_v22_package
```

Evidence paths are exclusive: keep the original output tree and use a
separate workspace for a fresh full repeat. Training resumes only jobs
whose run directories do not exist; preserve partial jobs for diagnosis.
The second CUDA calibration invocation reloads the exact checkpoint and
recomputes the threshold and confusion counts. This checks local numerical
reproducibility, not independent generalization.

By default the existing application does not register either V2.2 route.
For an isolated research-console deployment with the checked-out sources and
matching local reports mounted, set `WEBSEC_CODEBERT_V22_RESEARCH=1` in its
environment. Sign in as researcher/admin and open `/research/codebert-v22`
or POST source text to `/api/research/codebert-v22/predict`. Open-mode
requests are not accepted. The UI shows the model version, digest, raw
probability, threshold, strategy, windows/functions, source locations and
limitations. The service strictly verifies the tokenizer, architecture,
checkpoint bytes, inference/preprocessing source, and matching calibration
artifact. No registry model can fall back to or promote itself into the
existing Detect route. Native Windows model scoring remains unqualified.
