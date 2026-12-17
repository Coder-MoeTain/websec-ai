# Dataset provenance

Authoritative counts come from `reports/final_dataset_readiness.json` and `reports/license_report.json` after the rebuild commands in `DATASET_REPRODUCIBILITY.md`. `data/v1/` is immutable.

| Source | Provenance type | License on the rows | Role |
| --- | --- | --- | --- |
| OWASP Benchmark Java | public_benchmark | GPL-2.0-only | Supervised in-domain when CWE is in taxonomy |
| OWASP Benchmark Python | public_benchmark | GPL-3.0 | Supervised in-domain when CWE is in taxonomy |
| Juliet Java 1.3 | public_benchmark | Public domain in the United States; CC0 1.0 where NIST states that claim | External suite only |
| NIST SARD API cases | public_benchmark | Each case keeps the SARD rights statement | Supervised except conflicts |
| BADASS labs | public_benchmark | MIT | Supervised vulnerable/fixed pairs |
| Zenodo MLVD v2.0 | public_repository / CVE-linked | MIT (dataset); underlying repos keep their own licenses | Partially verified; `data/splits/real_world_cve.jsonl` |
| Semgrep rules | public_repository | Semgrep Rules License v1.0 | Unverified; held |
| Authored pairs | synthetic | MIT | Supervised and flagged synthetic |

## Inspected but not imported

| Candidate | Status |
| --- | --- |
| CVEfixes (`https://github.com/secureIT-project/CVEfixes`, Zenodo `https://zenodo.org/records/13118970`) | Schema and license inspected; ~12.7 GB SQL dump not downloaded; `reports/collection_failures.json` |
| DiverseVul / Big-Vul / Devign / PrimeVul | Registered candidates; not downloaded in this pass |
| Snyk vuln-code-db | Historical 404 / unavailable in prior manifests |

Project CodeNet judge outcomes are not vulnerability labels and are not imported as supervised rows.
