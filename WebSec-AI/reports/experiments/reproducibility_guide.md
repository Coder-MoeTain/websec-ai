# Reproducing WebSec-AI evaluation

## Prerequisites

```powershell
.\setup.ps1
.\.venv\Scripts\Activate.ps1
```

Pinned dependencies: `requirements.txt`. GPU (optional): CUDA 12.8 torch wheel.

## Checkpoint provenance

Expected fine-tuned file (may be absent from source ZIPs):

`models/finetuned/_retired_codebert_vuln/best.pt`

Verify:

```powershell
python -c "from src.training.checkpoint_verify import verify_checkpoint; import json; print(json.dumps(verify_checkpoint(), indent=2))"
```

Export a SHA-256 manifest + training/dataset provenance (weights not copied by default):

```powershell
python -m src.packaging.checkpoint_export
python -m src.packaging.checkpoint_export --include-weights
```

Artifacts:

- `reports/exports/checkpoint_package/CHECKPOINT_MANIFEST.json`
- `reports/exports/checkpoint_inclusion_status.json`

Do not substitute another model if verification fails. Do not claim a ZIP includes the checkpoint unless `weights_included` is true and the bytes exist.

Recorded evaluation metadata to preserve:

- Checkpoint SHA-256
- Dataset / split manifest SHA-256
- Base model identifier (`RETIRED_CODEBERT_BASE`)
- Operating threshold and selection criterion
- Evaluation ID

## Validation threshold calibration (no test leakage)

```powershell
python -m src.training.threshold_calibration --device cuda --min-recall 0.6
python -m src.reporting.validation_threshold_diagnosis
```

Writes:

- `reports/evaluation/threshold_calibration.json`
- `reports/selected_threshold.json`
- `reports/evaluation/validation_threshold_diagnosis.json`

## Evaluate

```powershell
python -m src.training.evaluate --device cuda --require-checkpoint --checkpoint models/finetuned/_retired_codebert_vuln/best.pt
```

Useful flags:

- `--protocol in_domain` (repeatable)
- `--threshold 0.5`
- `--skip-windows` (classification metrics without localization windows)

Outputs:

- `reports/evaluation_results.json`
- `reports/evaluation_history/` (prior reports preserved)
- `reports/web/evaluations/<evaluation_id>/`

## Dataset / truncation / Juliet audits

```powershell
python -m src.reporting.dataset_quality_report
python -m src.reporting.dataset_provenance_report
python -m src.reporting.token_truncation_audit
python -m src.reporting.truncation_experiment_plan
python -m src.reporting.juliet_external_diagnostics
python -m src.reporting.juliet_root_cause_analysis
python -m src.reporting.cross_project_leakage_audit
python -m src.training.cross_language_lolo --plan-only
```

## LOLO

Language slices ≠ LOLO. Prepare only:

```powershell
python -m src.training.cross_language_lolo --plan-only
```

Train only when intentional (expensive):

```powershell
python -m src.training.cross_language_lolo --held-out php --train
```

JavaScript remains `INSUFFICIENT_DATA` until enough independently labeled samples exist. Do not claim cross-language generalization until LOLO checkpoints are trained and evaluated.

## Truncation length experiments

Configs exist for 256 / 384 / 512 under `config/experiments/truncation/`. Default production length remains 256. Do not auto-launch training; record results in `reports/experiments/truncation_experiment_results.json` after explicit runs. Never select a length using test performance.

## Dashboard

```powershell
python -m src.web
```

Open `http://127.0.0.1:8765` → Evaluate / Experiments.

Export experiments: `GET /api/experiments/export?fmt=csv`

## Compatibility rule for experiment comparison

Compare evaluation metrics only when protocol and test-record identity (manifest hash) match.
Keep in-domain, cross-project, external Juliet, language slices, and true LOLO results in separate columns.
