# Dataset reproducibility

Commands below rebuild the working WebSec-Dataset from downloaded sources. They do not start model training and do not modify `data/v1/` (immutable snapshot).

## Prerequisites

- Python environment with project dependencies installed (`.venv`).
- Network access for first-time source downloads.

## Rebuild sequence

```text
python -m src.dataset.download
python -m src.dataset.collect --skip-download
python -m src.dataset.normalize
python -m src.dataset.validate
python -m src.dataset.deduplicate
python -m src.dataset.split
python -m src.dataset.completion_report
python scripts/final_dataset_reports.py
python -m pytest tests/test_dataset_completion.py tests/test_schema.py -q
```

Optional SARD expansion only:

```text
python -m src.dataset.collect --expand-sard-only
```

## Source notes

| Source | Import behavior |
| --- | --- |
| OWASP Benchmark Java | Verified via `expectedresults-1.2.csv`; supervised when CWE is in taxonomy. |
| OWASP Benchmark Python | Verified via `expectedresults-0.1.csv`; supervised when CWE is in taxonomy. |
| NIST SARD / Juliet | Metadata `good`/`bad` or Juliet method markers; Juliet stays external. |
| BADASS | Catalog vulnerable/fixed pairs; supervised benchmark labels. |
| Zenodo MLVD (DOI 10.5281/zenodo.13870382) | Partially verified vul/patch pairs; real-world CVE eval track; not main-train supervised. |
| Semgrep rules | Unverified; held out of supervised splits. |
| CVEfixes | Inspected; full ~12.7 GB SQL dump is not downloaded. |

## Portable paths

Reports and manifests use repository-relative paths under `data/` and `reports/`. Absolute Windows paths are not required to regenerate statistics.
