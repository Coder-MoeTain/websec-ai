# CodeBERT V2 dataset quality audit

**VERIFIED:** hashed and opened only frozen `train.jsonl` and `validation.jsonl`;
neither contained invalid records under the project's record schema. Class 0
means secure under the source label, not a proof of absence of all vulnerabilities;
class 1 means vulnerable under that source's label. No records were independently
adjudicated for this audit.

| Language | Train secure / vulnerable | Validation secure / vulnerable |
|---|---:|---:|
| Java | 583 / 681 | 148 / 130 |
| PHP | 109 / 226 | 27 / 49 |
| Python | 192 / 135 | 46 / 29 |
| JavaScript | 26 / 26 | 7 / 7 |
| Other | 0 / 0 | 0 / 0 |
| Total | 910 / 1,068 | 228 / 215 |

Training is 54.0% vulnerable; the whole validation split is 48.5%. The
recorded statuses are 1,532/319 benchmark labels, 296/72 SARD metadata labels,
and 150/52 controlled synthetic examples (train/validation). The 202 synthetic
rows lack an external source reference. The benchmark/SARD labels are
provenance-backed for their original benchmark tasks but not adjudicated
real-world ground truth. The manifest lists 2,606 excluded/held records,
including 2,230 partially verified CVE-related records; none were added to
fitting or calibration. No source was collected or relabeled in this phase.

**PARTIAL — leakage audit.** Zero cross-split record-ID, exact-source,
normalized-source, structural-signature, or source-reference collisions.
There were **11 near-duplicate pairs** spanning **10 validation rows** at
five-token shingle Jaccard ≥ 0.88, no conflicting labels in those pairs, and
**five shared recorded project IDs**. Structural matches and this lexical
threshold do not rule out shared vulnerable fragments, extracted functions,
forks, or unknown variants. The suites do not provide independent real-world
project evidence.
An additional key check found zero collisions among known project-qualified
`file` values (372 train and 88 validation) or recorded family or pair IDs,
but two shared `group_id` values. Rows without precise file provenance cannot
contribute to the file check; `group_id` is not proof of distinct repositories.

The original splits were left unchanged. The reproduction uses the original
1,978/443 rows. Prototypes exclude those 10 near-duplicate validation rows;
the remaining rows split into 336 for model selection and 97 for calibration.
The selection and calibration cohorts have no shared recorded project ID or
near-clone component; calibration still shares one project with training.
Its 41 positive labels and skewed source mix are limitations. Synthetic rows
remain in the fixed comparison and are reported separately in error analysis.
No previously excluded, weak real-world, conflicting, or unverified record was
upgraded to confirmed ground truth.

Data collection priority: independently adjudicated hard negatives and
context-sensitive positives, particularly indirect flows and defensive
counterexamples in auth, uploads, sanitization, and unsafe-operation classes.
Require project provenance, license and independent review before adding any.

[Machine-readable audit and cohort IDs](../../reports/codebert_v2/dataset_audit.json)
