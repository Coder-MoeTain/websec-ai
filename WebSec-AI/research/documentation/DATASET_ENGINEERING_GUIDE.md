# Dataset Engineering Guide

This guide documents the WebSec-AI research dataset pipeline under `research/scripts`.

## Immutable raw data

Never modify `datasets/raw/`. All outputs go to `normalized/`, `processed/`, `training|validation|testing/`, and `reports/`.

## Pipeline entrypoint

```powershell
cd E:\Projects\WebSec-AI
.\.venv\Scripts\python.exe research\scripts\run_dataset_pipeline.py --stage all
```

Stages: `inventory`, `normalization`, `mapping`, `instruction`, `splitting`, `validation`, `reports`, `training`, `all`.

## Existing adapters reused

- `research/scripts/mitre_attack_adapter.py`
- `research/scripts/nvd_cve_adapter.py`

## Governance

- No invented CVE–CWE or CVE–ATT&CK links
- Unknown remains unknown
- Simulated tool outputs are labeled
- Cybench missing tasks are excluded, not fabricated
