# Reproducibility Guide

```powershell
cd E:\Projects\WebSec-AI
.\.venv\Scripts\python.exe -m pip install ijson==3.6.0
.\.venv\Scripts\python.exe research\scripts\run_dataset_pipeline.py --stage all
```

Optional re-normalize MITRE/NVD:

```powershell
.\.venv\Scripts\python.exe research\scripts\mitre_attack_adapter.py
.\.venv\Scripts\python.exe research\scripts\nvd_cve_adapter.py
```

Split seed: `websec-ai-phd-split-v1` (see `assign_splits.py`).

Raw trees must remain unchanged for bit-reproducible provenance hashes.
