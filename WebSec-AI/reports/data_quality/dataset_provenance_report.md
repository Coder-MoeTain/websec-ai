# Dataset provenance terminology

## Correction

The legacy field `real_world_records: 2230` counted `provenance.real_world=True` rows that are
**partially verified CVE-related** samples, not confirmed independent incident ground truth.

| trust tier | count |
| --- | --- |
| Partially verified CVE-related | 2230 |
| Confirmed benchmark labels | 2177 |
| SARD metadata labels | 785 |
| Synthetic controlled | 248 |
| Unverified | 300 |

Policy: do **not** promote partially verified records to confirmed ground truth.

Clarifications:
- The figure 2230 refers to partially_verified CVE-related records (also exposed as splits/real_world_cve.jsonl and held out of supervised training).
- These rows carry provenance.real_world=True but are NOT independently confirmed incident GT.
- Benchmark labels (OWASP etc.) and SARD metadata are separate trust tiers.
- Synthetic controlled samples are labeled for training but are not real-world incidents.
