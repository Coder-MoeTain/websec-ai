# WebSec-Dataset

`data/v1/` is the immutable frozen snapshot (2,561 validated records). The working validated file is regenerated from `data/raw/` and currently holds **5,740** schema-valid records after OWASP BenchmarkPython, Zenodo MLVD, and additional NIST SARD collection. Earlier documentation figures such as 2,697 or 2,808 refer to prior migrated/v2 snapshots, not the current validated file. See `reports/final_dataset_readiness.json` and `reports/phase1_authoritative_audit.md` for measured counts.

JSONL integrity is audited by `python -m src.dataset.integrity`. The aspirational 12,000-record target is not claimed. Semgrep records stay unverified. Synthetic records stay marked synthetic. Unknown CWE labels are not filled in. Zenodo MLVD rows are partially verified and are not main-train supervised.

## Intended use

WebSec-Dataset is a research dataset for training and evaluating source-code classifiers on web-application weaknesses. The supervised task is binary: vulnerable or secure. It is not a benchmark claim about production detectors, and it is not a substitute for a secure code review.

Appropriate uses are error analysis, baseline / controlled fine-tuning, and study of dataset bias. Inappropriate uses are ranking commercial products from these splits alone, or describing synthetic or benchmark examples as production incidents.

## Label definitions

- `1`: the record's source metadata or its authored construction says the code is vulnerable for the stated CWE.
- `0`: the record's source metadata or its authored construction says the code is not vulnerable for the stated CWE.
- `null`: the available evidence does not support a binary label. These records are excluded from supervised train/validation/test.

Verification states used in this pipeline: `synthetic_controlled`, `benchmark_label`, `sard_metadata` (supervised when eligible), `partially_verified` (Zenodo MLVD; real-world eval / review), `unverified` (Semgrep), `unsupported_cwe` (excluded from taxonomy training).

## Composition (authoritative current files)

Regenerate with `python scripts/final_dataset_reports.py`. At the strengthen pass that produced this card:

- Validated: 5,740 (CSV matches)
- Supervised allowed after conflict withholding: ~3,134
- In-domain splits: train 1,978 / validation 443 / test 454
- External Juliet: 259
- Held (includes Semgrep + partially verified + conflicts): 2,606
- Real-world CVE eval track: 2,230 (Zenodo MLVD pairs)
- v1 immutable validated: 2,561
- Prior v2 snapshot: 2,808

Languages in the schema are PHP, Python, JavaScript, and Java. The CWE list is CWE-89, CWE-79, CWE-78, CWE-22, CWE-502, CWE-918, CWE-287, CWE-862, CWE-798, and CWE-327.

## Collection methodology

- OWASP Benchmark Java: `expectedresults-1.2.csv` (GPL-2.0-only).
- OWASP Benchmark Python: `expectedresults-0.1.csv` (GPL-3.0).
- Juliet Java 1.3 and NIST SARD API cases with metadata labels.
- BADASS vulnerable/fixed labs.
- Zenodo multi-language vulnerability dataset v2.0 (DOI 10.5281/zenodo.13870382, MIT): taxonomy CWE pairs only; capped per language×CWE; partially verified.
- Semgrep rule tests: unverified.
- CVEfixes: schema/license inspected; full SQL dump (~12.7 GB) not downloaded.
- Authored synthetic pairs remain marked synthetic.

## Provenance

Every record has `provenance.source`, `provenance.source_reference`, `provenance.project_id`, and a validation object. Synthetic and benchmark suites set `real_world` false. Zenodo MLVD sets `real_world` true and preserves CVE/CWE/repo metadata when present.

## Known biases and gaps

- Java remains dominant in supervised rows.
- JavaScript non-synthetic supervised coverage remains thin.
- CWE-287 and CWE-918 supervised counts remain below the aspirational 50-record milestone.
- Zenodo patches are not assumed to make an entire file secure.
- CVEfixes method-level rows were not imported.

## Limitations

See `LIMITATIONS.md`. Mixed evidence is not forced into a binary label. Legitimate vulnerable/fixed pairs that share a `pair_id` are not treated as harmful label conflicts with each other.
