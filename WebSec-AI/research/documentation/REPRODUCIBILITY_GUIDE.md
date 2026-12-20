# Reproducibility Guide

Current checkout: `D:\CKKO\WebSec-AI\WebSec-AI`. The project `.venv` may be broken; a known working interpreter on this host is `C:\Users\Administrator\AppData\Local\Programs\Python\Python314\python.exe`.

```powershell
cd D:\CKKO\WebSec-AI\WebSec-AI
C:\Users\Administrator\AppData\Local\Programs\Python\Python314\python.exe -m pip install ijson==3.6.0
C:\Users\Administrator\AppData\Local\Programs\Python\Python314\python.exe research\scripts\run_dataset_pipeline.py --stage all
```

Optional re-normalize MITRE/NVD:

```powershell
C:\Users\Administrator\AppData\Local\Programs\Python\Python314\python.exe research\scripts\mitre_attack_adapter.py
C:\Users\Administrator\AppData\Local\Programs\Python\Python314\python.exe research\scripts\nvd_cve_adapter.py
```

Split seed: `websec-ai-phd-split-v1` (see `assign_splits.py`).

Raw trees must remain unchanged for bit-reproducible provenance hashes.
