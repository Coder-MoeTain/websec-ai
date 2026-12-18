# WebSec-AI development report

This report records the local build completed on 27 November 2026 on Windows, using the CPU PyTorch wheel. It is not an Apple Silicon run. The device selector fell back to CPU because neither CUDA nor MPS was available. No fine-tuning run was started.

## Implemented features

- Environment files: `requirements.txt`, `setup.sh` for macOS and Linux, and `setup.ps1` for a Windows CPU wheel.
- Device selection: CUDA, then Apple MPS, then CPU.
- CodeBERT download and offline reload for `RETIRED_CODEBERT_BASE` only. A failed download does not fetch another model.
- Collectors for OWASP Benchmark Java, Juliet Java 1.3, the NIST SARD search API, Semgrep rules, the missing Snyk repository, and Project CodeNet metadata.
- 160 authored synthetic pairs, marked synthetic and not real-world.
- JSONL schema, normalization, validation, exact and near-duplicate detection, and project-level splits with seed 42.
- A CodeBERT encoder plus dropout and a two-class head. Pooling uses `pooler_output`.
- Training code with class weights, gradient accumulation, early stopping on validation macro F1, truncation reports, and checkpoints stored outside the pretrained directory.
- Evaluation of the majority-class baseline. Fine-tuned scores are reported as not run.

24 pytest tests passed after the final code changes.

## Downloaded model files

Repository `RETIRED_CODEBERT_BASE`, revision `3b0952feddeffad0063f274080e3c23d75e7eb39`, downloaded 2026-11-27. The local directory is `models/base/_retired_codebert_base`.

Verification on CPU loaded the tokenizer and `AutoModel`, tokenized PHP, Python, JavaScript, and Java, and ran a forward pass. The hidden state is 768-dimensional. `pooler_output` is present. The configuration reports RoBERTa, vocabulary size 50265, and maximum position embeddings 514.

Saved weight and tokenizer files include `config.json`, `pytorch_model.bin`, `vocab.json`, `merges.txt`, `tokenizer_config.json`, `special_tokens_map.json`, `README.md`, plus the TensorFlow, Flax, and Rust weight files that the snapshot contains. `model_manifest.json` records file sizes and SHA-256 hashes.

The Hugging Face card did not return a license field, and the downloaded README has no license section. The manifest leaves `license` null instead of filling in a guess.

Downloading this checkpoint does not create a trained vulnerability detector.

## Collected dataset counts

Raw records written: 3577. Malformed lines: 0.

| Source | Records | Supervised use |
| --- | --- | --- |
| OWASP Benchmark Java, commit `10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17` | 2740 parsed, matching the benchmark file count | 1724 with a v1 CWE. 1016 use another CWE and are in `data/excluded.jsonl` |
| Juliet Java 1.3, at most 25 files for each original CWE | 259 method records | Yes. The whole suite is one project |
| NIST SARD API, 45 small archives | 118 records, 97 Java and 21 PHP | 67 after exact-duplicate label conflicts were withheld |
| Semgrep rules, commit `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2` | 300, the configured cap | No. Annotations stay unverified |
| Synthetic authored pairs | 160 (80 pairs, all 4 languages and all 10 CWEs) | Yes, except none were label conflicts |
| Snyk `vuln-code-db` | 0 | The GitHub repository returns 404. Nothing was scraped |
| Project CodeNet, commit `49cb69298cc982131d74b210a559268df20b8b67` | 0 labeled | Judge status is not a vulnerability label. The 7.8 GB archive was not downloaded |

Normalized and schema-valid records: 2561. Excluded for an unsupported language or CWE: 1016, all from OWASP categories outside the v1 list. Second-pass schema failures: 0.

Validated label counts: 1445 vulnerable, 1116 secure. Language counts: Java 2317, Python 102, JavaScript 78, PHP 64. Every v1 CWE has at least one validated record. Java and the public CWE categories dominate.

## Validation results

Deduplication kept every row. It found 21 exact-duplicate clusters, 126 structural clusters, and 43 near-duplicate clusters at Jaccard 0.92. 55 records had an exact normalized copy with the opposite label: 51 SARD good/bad pairs whose comment-stripped text matches, and 4 Semgrep snippets. The SARD conflicts were removed from supervised eligibility and the previous eligibility flag was kept on the record.

Project-level split, seed 42, after that filter:

| Split | Records | What it contains |
| --- | --- | --- |
| Train | 1724 | The OWASP Benchmark project. All Java. 907 vulnerable, 817 secure |
| Validation | 227 | Synthetic pairs and the SARD cases that were not in conflict. PHP 61, Python 40, JavaScript 40, Java 86 |
| Test | 259 | The Juliet project. All Java. 220 vulnerable, 39 secure |
| Held out | 351 | 300 unverified Semgrep records and 51 conflicted SARD records |

The realized ratios are not 70/15/15. OWASP and Juliet are each larger than the validation or test target, so each stays in one partition. There are 124 groups. The largest group has 1724 records.

The majority-class baseline predicts the training majority, which is vulnerable. On the Juliet test split that produces accuracy 0.8494, precision 0.8494, recall 1.0, F1 0.9186, macro F1 0.4593, weighted F1 0.7803, false positive rate 1.0, and false negative rate 0.0. The high accuracy is the class imbalance of the Juliet slice. Macro F1 is the figure that shows the baseline is weak. No fine-tuned CodeBERT score exists. No comparison with Semgrep or CodeQL was run.

## Remaining problems

- This machine did not exercise the MPS path. CUDA was also absent.
- The test split is entirely Juliet and entirely Java. It cannot support a claim about PHP, Python, or JavaScript, or about production code.
- Juliet remains a synthetic suite with repetitive structure. NIST has warned that it is a poor sole basis for real-world performance.
- Several v1 weaknesses are missing from the test split: CWE-502, CWE-918, CWE-287, and CWE-862. They appear in the synthetic validation records.
- Some SARD good and bad cases are the same program once comments and whitespace are removed. They were withheld rather than given a forced label.
- The Semgrep collector stopped at 300 snippets. The rest of the checkout was not parsed, and none of the parsed snippets are supervised labels.
- Snyk contributed no code. CodeNet contributed no vulnerability labels.
- The default maximum length of 256 will truncate long benchmark methods. Training writes that fact to `reports/truncation_report.jsonl` when it is run.
- The CodeBERT license field could not be confirmed from the downloaded card or README.
- No fine-tuned checkpoint has been trained, so there is no model result to compare with the majority baseline.

## Commands to start training

From `e:\Projects\WebSec-AI` with the virtual environment active:

```bash
python -m src.training.train --device cpu
python -m src.training.evaluate --device cpu
```

On an Apple Silicon Mac, omit `--device cpu` so the selector can use MPS. The initial settings are learning rate `2e-5`, 3 epochs, batch size 8, weight decay `0.01`, and maximum length 256. Validation macro F1 selects the checkpoint. The test split is not read during training.

A two-step smoke run, which is not a research result, is:

```bash
python -m src.training.train --max-steps 2 --device cpu
```
