# WebSec-AI NVD CVE 2.0 Adapter

## Important feed policy
The default run processes the annual feeds only (2020–2026). It deliberately excludes `recent` and `modified` because those feeds overlap annual feeds and each other. Use `--include-recent-modified` only when you intentionally want an all-feed snapshot; duplicate CVE IDs are consolidated by the latest `lastModified` timestamp and contributing feeds are recorded.

The adapter does not assume the annual feeds are mutually exclusive. It deduplicates by CVE ID and retains the record with the newest `lastModified` timestamp.

## Install dependency
The NVD feeds are gzip-compressed and can be large when decompressed. The adapter uses streaming parsing to avoid loading a full feed into memory:
```powershell
python -m pip install ijson
```

## Install and run
Copy `nvd_cve_adapter.py` to:
`E:\Projects\WebSec-AI\research\scripts\nvd_cve_adapter.py`

Then:
```powershell
cd E:\Projects\WebSec-AI
python .\research\scripts\nvd_cve_adapter.py
```

Optional all-feed snapshot:
```powershell
python .\research\scripts\nvd_cve_adapter.py --include-recent-modified
```

## Output
`datasets/normalized/nvd_cve/nvd_cve.jsonl`
`datasets/normalized/nvd_cve/normalization_summary.json`

Each record retains CVE ID, descriptions, published/modified timestamps, status, CVSS metrics, weaknesses/CWE values, full affected-configuration trees, references, source feed, and source SHA-256.

Raw `.json.gz` and `.meta` files are never modified. No network requests or security-tool execution are performed. `split` remains `unassigned`.
