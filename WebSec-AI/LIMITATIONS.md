# Limitations

- `data/v1/` is frozen at 2,561 validated records. The working validated file is larger (see `reports/final_dataset_readiness.json`). Earlier mentions of 2,697 or 2,808 are prior snapshots, not the current authoritative count.
- The collection target of 12,000 records (3,000 per language) was not met and was not filled with invented rows.
- Java still dominates supervised rows. JavaScript non-synthetic supervised/train coverage remains thin (below the 100-record milestone).
- CWE-287 and CWE-918 supervised counts remain below the aspirational 50-record milestone in the strengthen pass that produced this file.
- Zenodo MLVD vulnerable/patch pairs are partially verified dataset metadata. They support a separate real-world CVE evaluation track and are not treated as independently re-audited ground truth for main-train supervision.
- A fixing commit or patch column does not prove that every related function or the entire file is secure.
- CVEfixes was inspected but its ~12.7 GB SQL dump was not downloaded; no CVEfixes method-level rows were imported.
- Semgrep comments are not independent ground truth.
- Synthetic records remain marked synthetic and are not real-world incidents.
- Benchmark suites (OWASP, Juliet, BADASS) are constructed tests, not production vulnerability incidents.
- Exact/structural opposite-label collisions outside intentional remediation pairs are withheld from supervised splits.
- This document does not claim CUDA/MPS training results, commercial product rankings, or research-grade completeness merely from record counts.
