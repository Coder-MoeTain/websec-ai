# Reproducibility

## Environment

Python 3.12, packages pinned in `requirements.txt`, CPU PyTorch wheel on Windows. The v2 counts in `DEVELOPMENT_REPORT.md` were produced in this checkout on 27 November 2026.

## Data that must not be regenerated over

- `data/v1/` is the extracted pre-upgrade snapshot. Do not write into it.
- `models/base/_retired_codebert_base` is the pretrained checkpoint. Training refuses to write there.
- `data/v2/records.jsonl` is a migration. Running `python -m src.dataset.migrate` again reads the working validated file and rewrites only the v2 file.

## Commands that reproduce the v2 artifacts

```bash
python -m src.dataset.migrate
python -m src.dataset.quality
python -m src.dataset.split --config configs/experiments.yaml
python -m src.evaluation.run_all
python -m src.evaluation.statistics
python -m src.evaluation.ablation
pytest
```

`run_all` refits the linear models. The bootstrap uses seed 42 and 1,000 resamples. Logistic regression seeds are 41, 42, and 43. The split seed recorded by the existing manifest is 42.

## Commands that configure training and do not start it

```bash
python -m src.model.download_model
python -m src.training.train_multitask
python -m src.dataset.collect --config configs/collection.yaml
```

Add `--live-probe` to the collect command only when a network check of the GitHub repository metadata is intended. That probe still does not download dataset records.

A neural smoke test uses a random tiny encoder and is not a result:

```bash
python -m src.training.train_multitask --execute --max-steps 1
```

## Seeds that were not run

The multi-task configuration lists three neural seeds. None was executed. The published logistic-regression seeds happened to match each other; that match should be reported as observed, not replaced by a single best seed.
