# WebSec-AI final completion report

Date: 27 November 2026. Host: Windows, CPU PyTorch wheel. retired binary classifier was not fine-tuned. No sample, label, or neural score was invented.

The frozen v1 snapshot remains under `data/v1/`. The working dataset and `data/v2/` are the upgraded research tree.

## 1. JSONL integrity

Every canonical JSONL file was audited with `python -m src.dataset.integrity`.

| Result | Value |
| --- | --- |
| Canonical integrity gate | PASS |
| Malformed records found | 0 |
| Recovered from raw sources | 0 |
| Quarantined | 0 |
| Invented records | 0 |

Reports: `reports/dataset/jsonl_integrity_report.json`, `reports/dataset/malformed_records.jsonl`, `reports/dataset/recovery_report.md`.

Earlier confusion about “malformed lines” came from counting escaped `\\n` sequences inside `source_code` strings. Those are not physical JSONL line breaks. `data/malformed.jsonl` and `data/validation_failures.jsonl` are empty by design after a clean normalize/validate pass. DEVELOPMENT_REPORT’s “zero malformed” statement matches the files.

SHA-256 hashes for the rebuilt canonical files are recorded in the integrity report. Examples:

- `raw_dataset.jsonl`: 3,824 objects, `5594b751…534e`
- `normalized_dataset.jsonl` / `validated_dataset.jsonl`: 2,808 objects
- `splits/train.jsonl`: 1,487; `validation.jsonl`: 362; `test.jsonl`: 349

## 2. Dataset counts

| Stage | Raw | Schema-valid | Supervised eligible | Train | Val | Test | External Juliet |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Frozen v1 | 3,577 | 2,561 | 2,210 in v1 splits | 1,724 | 227 | 259 | n/a (Juliet was the test split) |
| After this completion pass | 3,824 | 2,808 | 2,457 | 1,487 | 362 | 349 | 259 |

v2 migration: 2,808 records in `data/v2/records.jsonl`, invented 0. Aspirational target 12,000; shortfall 9,192. No fabricated fill.

This pass appended **111** additional NIST SARD records (PHP) onto the existing SARD raw file (166 → 277). Java sparse CWE queries added 0. The SARD API returned no Python or JavaScript cases for the requested CWEs.

## 3. Language distribution

| Language | Validated | Independent supervised | Synthetic supervised | In-domain test | Cross-language status |
| --- | ---: | ---: | ---: | ---: | --- |
| Java | 2,333 | 2,029 | 56 | 275 | scoreable |
| PHP | 247 | 180 | 64 | 46 | scoreable |
| Python | 126 | 0 | 64 | 14 | insufficient |
| JavaScript | 102 | 0 | 64 | 14 | insufficient |

Unique projects: 331. Unique function hashes: 2,771. Public benchmark/SARD rows: 2,260. Synthetic: 248. Semgrep unverified: 300.

## 4. Ten-CWE distribution

In-domain test CWE counts after the rebuild:

| CWE | Test | Note |
| --- | ---: | --- |
| CWE-89 | 97 | |
| CWE-79 | 84 | |
| CWE-78 | 50 | |
| CWE-22 | 44 | |
| CWE-327 | 40 | |
| CWE-862 | 11 | thin |
| CWE-287 | 8 | thin |
| CWE-918 | 8 | thin |
| CWE-502 | 7 | thin |
| CWE-798 | 0 | present in Juliet external / train / val only |

Multi-label supervised rows in the migrated data: 0. The model and loss support multi-label; the dataset does not yet contain one.

Coverage matrix: `reports/dataset/cwe_language_coverage_matrix.json`.

## 5. Provenance and licenses

| Source | Records | License | Role |
| --- | ---: | --- | --- |
| OWASP Benchmark | 1,724 | GPL-2.0-only | public benchmark |
| Semgrep rules | 300 | Semgrep Rules License v1.0 | unverified annotations |
| NIST SARD API | 277 | per-case SARD statement | public benchmark |
| Juliet Java 1.3 | 259 | public domain US / CC0 claim | external |
| Synthetic | 248 | MIT | authored, flagged |

Snyk still unavailable (HTTP 404). DiverseVul, Big-Vul, Devign, CVEfixes, and PrimeVul remain blocked without a local inspected sample. C/C++ corpora were not imported as web-language data.

## 6. Split leakage

In-domain `split_group_id` overlap across train/validation/test: **0**.

Cross-project holdout: 55 records (Java 21, PHP 34), both scoreable. Python/JavaScript have no independent SARD holdout.

## 7. Model architecture

Shared encoder: `RETIRED_CODEBERT_BASE` in `models/base/_retired_codebert_base` (not overwritten).

Heads (`src/model/multitask.py`, `src/model/heads/`, `src/model/localization.py`, `src/model/calibration.py`):

- A binary (secure / vulnerable)
- B ten-CWE sigmoid multi-label with masked unknowns
- C token-span localization with line mapping
- D confidence logit (loss weight 0 until calibration labels exist)

LoRA optional. Full fine-tuning path and multitask trainer exist. Gradient accumulation remainder and scheduler step counts are corrected.

## 8. Completed training runs

| Run | Status |
| --- | --- |
| Multi-task retired binary classifier fine-tuning | not started |
| Binary retired binary classifier fine-tuning | not started |
| Frozen-head training | not started |
| Multitask manifest | written by `train_multitask` without loading the encoder |

## 9. Actual evaluation metrics

In-domain test (349 records). Vectorizer fit on train (1,487) only. Juliet not merged.

| Predictor | Accuracy | Macro F1 |
| --- | ---: | ---: |
| Majority (always vulnerable) | 0.539 | undefined (never predicts secure) |
| TF-IDF + logistic regression (balanced, seeds 41–43) | 0.905 | 0.905 |
| TF-IDF + linear SVM | ~0.945 | 0.945 |
| retired binary classifier frozen / fine-tuned / multitask | not run | not run |
| Semgrep / CodeQL / hybrid | not executed | not executed |

Logistic-regression bootstrap 95% interval and McNemar versus majority are in `reports/evaluation/baselines.json` and `reports/statistical/summary.json`. Ablation registry A–H remains not_run for neural studies; the balanced vs unbalanced logistic comparison is labeled as a linear proxy only.

## 10. Test results

`pytest` collected **62** tests; all passed. New coverage includes JSONL integrity recovery, quarantine, and the existing v2 suite. One FutureWarning remains from an older `torch.load` call in `tests/test_research.py`.

## 11. Remaining blockers

1. Python and JavaScript still have **zero** independent supervised records; cross-language and cross-project claims for those languages are blocked.
2. CWE-798 has **no** in-domain test rows; four other CWEs are thin (&lt;20).
3. No neural fine-tuning has been executed, so PhD experimental readiness cannot be marked complete.
4. Semgrep and CodeQL were not run.
5. Dataset size remains 2,808, not 12,000.
6. About 80% of labeled vulnerable spans still exceed 256 retired binary classifier tokens; the checkpoint max position size is 514.

## 12. Readiness matrix

| Gate | Status |
| --- | --- |
| Dataset integrity | Completed |
| Multi-language ready | Partially completed |
| Ten-CWE ready | Partially completed |
| PhD experiment ready | Partially completed |

`ready_for_baseline_training`: true. `ready_for_generalization_claims`: false.

## 13. Reproduction commands

```bash
python -m src.dataset.integrity
python -m src.dataset.collect --expand-sard-only
python -m src.dataset.normalize
python -m src.dataset.validate
python -m src.dataset.deduplicate
python -m src.dataset.split
python -m src.dataset.migrate
python -m src.dataset.quality
python -m src.dataset.split --config configs/experiments.yaml
python -m src.dataset.coverage_matrix
python -m src.training.train_multitask
python -m src.evaluation.run_all
python -m src.evaluation.statistics
python -m src.evaluation.ablation
python -m src.training.readiness
pytest
```

Full neural training is still opt-in and was not started:

```bash
python -m src.training.train --device cpu
python -m src.training.train_multitask --execute --max-steps 1
```
