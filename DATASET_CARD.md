# WebSec-Dataset v1.0

## Intended use

WebSec-Dataset v1.0 is a research dataset for training and evaluating source-code classifiers on web-application weaknesses. The supervised task in this version is binary: vulnerable or secure. It is not a benchmark claim about production detectors, and it is not a substitute for a secure code review.

Appropriate uses are error analysis, baseline training, and study of dataset bias. Inappropriate uses are ranking commercial products from these splits alone, or describing synthetic examples as incidents that occurred in a real system.

## Label definitions

- `1`: the record's source metadata or its authored construction says the code is vulnerable for the stated CWE.
- `0`: the record's source metadata or its authored construction says the code is not vulnerable for the stated CWE.
- `null`: the available evidence does not support a binary label. These records are excluded from train, validation, and test.

A Semgrep `ruleid` or `ok` comment is stored, but the validation status remains `unverified` because the comment only says whether a rule is expected to match.

## Composition

The composition of a checkout is whatever `reports/dataset_statistics.csv` and `reports/dataset_quality_report.json` contain after `normalize`, `validate`, and `deduplicate`. Those files are the count of records actually parsed. A target of 2,000 samples is a planning figure, not a guaranteed size.

The 27 November 2026 Windows build produced 3577 raw records, 2561 schema-valid records, and 2210 supervised records after label conflicts were withheld. The supervised split was 1724 train, 227 validation, and 259 test. Java accounts for 2317 of the validated records. Details and the reasons those ratios differ from 70/15/15 are in `DEVELOPMENT_REPORT.md`.

Languages in the schema are PHP, Python, JavaScript, and Java. The CWE list is CWE-89, CWE-79, CWE-78, CWE-22, CWE-502, CWE-918, CWE-287, CWE-862, CWE-798, and CWE-327.

Public Java suites dominate the records that come from OWASP Benchmark and Juliet. PHP, Python, and JavaScript are covered by the synthetic pairs and by any small SARD cases the API returns. That imbalance is reported. It is not corrected by inventing records.

## Collection methodology

Each source has its own collector. A collector that cannot download or parse records logs the failure and leaves the other sources running.

- OWASP Benchmark Java is cloned from GitHub. Labels come from `expectedresults-1.2.csv`. The explanation quotes that expected result. It does not add a new audit.
- Juliet Java 1.3 is the NIST test-suite archive. A file usually contains both a bad method and repaired methods, so the file is not given one label. A method is vulnerable only when its name starts with `bad` and it contains `POTENTIAL FLAW` but not `FIX:`. A method is secure only when its name starts with `good` and it contains `FIX:` but not `POTENTIAL FLAW`. The number of files per original CWE is capped and the cap is recorded.
- Juliet child identifiers are mapped onto the v1 list only for CWE-23 and CWE-36 (path traversal), CWE-80, CWE-81, and CWE-83 (cross-site scripting), and CWE-259 and CWE-321 (hard-coded credentials). `original_cwe_id` keeps the Juliet identifier.
- The SARD search API supplies additional cases. Only metadata state `good` or `bad` becomes a binary label. Archives over the configured size limit are skipped.
- Semgrep rule tests are parsed from the rules repository. They stay unverified.
- `github.com/snyk/vuln-code-db` is checked through the GitHub API. If it is missing, no Snyk page is scraped.
- Project CodeNet's GitHub documentation is cloned. Submission status is an online-judge outcome. No vulnerability labels are created, and the full data archive is not downloaded.
- Synthetic pairs are written by `generate_synthetic` from authored templates. Both sides of a pair share a project id.

## Provenance

Every record has `provenance.source`, `provenance.source_reference`, `provenance.project_id`, and a validation object with `status` and `method`. Synthetic records set `synthetic` and `real_world` to false. Benchmark and Juliet records also set `real_world` to false because those suites are constructed test cases.

## Known biases

- Java is over-represented in the public suites used here.
- Juliet flow variants are near copies. The duplicate report and the project-level split exist because a random split would leak those copies.
- Function names and comments in Juliet, including `bad` and `POTENTIAL FLAW`, are shortcuts a model can memorize.
- Synthetic pairs share a regular style. They are useful as controlled contrasts and weak as a substitute for production code.
- Secure and vulnerable synthetic functions are intentionally similar. That reduces one shortcut and does not remove others, such as the presence of `prepareStatement` or `htmlspecialchars`.
- CWE coverage is uneven because several weakness classes are absent from Juliet Java 1.3 and from the OWASP Benchmark category list.

## Limitations

Mixed evidence is not compressed into a binary label. Records that fail the schema are written to `data/excluded.jsonl` rather than deleted. Exact duplicates with opposite labels remain in `data/validated_dataset.jsonl` and are removed from supervised eligibility, with the previous value kept on the record.

The dataset does not measure exploitability in a running application. A Juliet `FIX` comment is the suite's own marking.

## Ethical considerations

The vulnerable examples show insecure programming patterns so a detector can be trained and inspected. They are paired with a remediation. They are not instructions for attacking a system. Do not point this dataset at private source code without permission. Do not describe a synthetic record as a vulnerability that was found in a named product.

Semgrep-derived snippets are for internal research under the Semgrep Rules License v1.0 and are marked as not redistributable.

## Licensing

- Project code and synthetic examples: MIT.
- OWASP Benchmark excerpts: GPL-2.0-only.
- Juliet Java 1.3: public domain in the United States; CC0 1.0 for foreign rights claimed by NIST.
- Other SARD cases: the rights statement attached to the individual SARD record.
- Semgrep rules: Semgrep Rules License v1.0.
- Project CodeNet documentation: Apache-2.0. No CodeNet submissions are included as labeled records.
