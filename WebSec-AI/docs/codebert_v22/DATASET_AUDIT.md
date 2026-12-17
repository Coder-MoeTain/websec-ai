# CodeBERT V2.2 development dataset audit

Dataset version `1.0.0`, parent manifest SHA-256
`a08f916c4c730b031afb12496d4654f0d72fddeb07a3e8c4cad79d1a1f2f5b0b`.
This audit precedes and applies to all six checkpoints in the [training
matrix](EXPERIMENTS.md); the selected digest comes from the
[model registry](../../reports/codebert_v22/model_registry.json).

The original training and validation files contained 2,421 records.
Three project groups overlapped under the V2.2 identity policy. The
1,471-row Java and 288-row Python OWASP benchmark components are too
large for either target evaluation slice. The group partition keeps
them in fitting, and assigns the remaining project/clone components
without consulting model results. BADASS variants are grouped by their
common repository; SARD release suffixes cannot split a case family.

The graph links exact and normalized code, five-token shingle Jaccard
≥0.88, known projects, and recorded source, family, pair, and group IDs.
There were 74 near-duplicate pairs across the pooled development records.
Eleven rows with near clones bearing conflicting labels were excluded;
no labels were changed and exclusions did not break clone linkages.
The new partition has zero measured known-project or near-clone overlap.
There was one repeated exact/normalized code key, and both records
stayed in one role. Coarse structural signatures still overlap across
train/selection (9), train/calibration (9), and selection/calibration
(11) keys. These signatures alone cannot distinguish common scaffolding
from related source. Full leakage clearance remains unproven.

| Cohort | Secure | Vulnerable | Total | Synthetic | Known groups |
|---|---:|---:|---:|---:|---:|
| Train | 942 | 973 | 1,915 | 48 | 134 |
| Selection | 77 | 138 | 215 | 76 | 168 |
| Calibration | 114 | 166 | 280 | 78 | 152 |

Selection contains 143 PHP, 32 Java, 22 Python, and 18 JavaScript
records. The PHP-heavy distribution and the source-specific labeling
schemes affect all aggregate comparisons. JavaScript has only eight
fitting records. Languages may have weak or entirely synthetic support
in a slice; the machine audit identifies origin and recorded label
confidence separately. A benchmark or SARD label is not independently
reviewed ground truth. These are development results, not estimates of
unseen-repository accuracy.

**Independent gate: blocked.** Historical test rows were not opened or
mounted. The split is already documented as used by prior studies.
Canonical forks, corpus reuse beyond recorded provenance, and test
overlap cannot be cleared without a custodian inventory and fresh labels.

[Frozen audit, exclusions, source/class/language distribution, and cohort IDs](../../reports/codebert_v22/dataset_audit.json)
· [Exact, normalized, and structural duplicate diagnostics](../../reports/codebert_v22/duplicate_diagnostics.json)
