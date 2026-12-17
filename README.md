# WebSec-AI

WebSec-AI is a research codebase for a domain-specific model that classifies web-application source code as vulnerable or secure. This first phase builds a versioned dataset, checks it, and prepares Microsoft CodeBERT for supervised fine-tuning. Downloading CodeBERT does not produce a trained security model.

The initial task is binary classification. Multi-class CWE classification and comparison with Semgrep or CodeQL are later work. No result in this repository claims that a fine-tuned model is better than a static-analysis tool.

## Hardware

Dataset preparation runs on CPU. Training selects the device in this order: NVIDIA CUDA, Apple MPS, then CPU. An NVIDIA GPU is not required. The intended development machine is an Apple Silicon Mac. The same code runs on Windows and Linux with the CPU PyTorch wheel.

## Layout

- `src/dataset` collects, generates, validates, and splits records.
- `src/model` downloads CodeBERT and defines the classifier, tokenizer, and inference wrapper.
- `src/training` fine-tunes and evaluates. Nothing in setup starts a training run.
- `config/default.yaml` holds dataset and source settings.
- `config/model.yaml` and `config/train.yaml` hold model and training settings separately from the Python code.
- `models/base/codebert-base` is reserved for the untouched pretrained checkpoint.
- `models/finetuned/codebert-vuln` is reserved for fine-tuned checkpoints.

## Environment

Python 3.11 or 3.12.

macOS or Linux:

```bash
bash setup.sh
source .venv/bin/activate
```

Windows, using the CPU PyTorch wheel:

```powershell
.\setup.ps1
.\.venv\Scripts\Activate.ps1
```

Pinned packages are in `requirements.txt`. On Windows, install them with the CPU index so pip does not replace the CPU wheel with a CUDA build:

```powershell
pip install -r requirements.txt --index-url https://download.pytorch.org/whl/cpu --extra-index-url https://pypi.org/simple
```

## Commands

Run these from the repository root, with the virtual environment active.

```bash
python -m src.model.download_model
python -m src.dataset.download
python -m src.dataset.collect
python -m src.dataset.generate_synthetic
python -m src.dataset.normalize
python -m src.dataset.validate
python -m src.dataset.deduplicate
python -m src.dataset.split
python -m src.training.train
python -m src.training.evaluate
```

`download` and `collect` continue after a source fails. The failure is written to `data/source_manifest.json`. `collect` downloads anything that is not already present, then parses it.

Training reads only `data/splits/train.jsonl` and `data/splits/validation.jsonl`. The test split is read by evaluation. A short debugging run is available:

```bash
python -m src.training.train --max-steps 2 --device cpu
```

That run is an integration check. It is not a research result. Evaluation writes a majority-class baseline whenever the splits exist. It scores a fine-tuned checkpoint only when `models/finetuned/codebert-vuln/best.pt` exists. An untrained classification head is scored only with `--include-untrained-head`, and the report labels that score as a random head.

```bash
pytest
```

## Dataset

WebSec-Dataset v1.0 uses JSONL records. Labels are `1` for vulnerable, `0` for secure, and `null` when the evidence does not support a binary label. Null and unverified records stay out of the supervised splits.

Sources:

| Source | What is collected |
| --- | --- |
| OWASP Benchmark Java | File-level labels from `expectedresults-1.2.csv`. CWE values outside the v1 list are preserved and excluded from supervised training. License: GPL-2.0-only. |
| NIST Juliet Java 1.3 | Methods whose Juliet comments are unambiguous. `goodG2B` methods are skipped because they mix a safe source with a vulnerable sink. The suite is public domain in the United States, with CC0 offered for foreign rights. |
| NIST SARD API | Small test cases whose metadata state is `good` or `bad`. Large archives are skipped. Mixed cases are not forced into a binary label. |
| Semgrep rules | `ruleid` and `ok` snippets are stored as unverified. They are rule-test annotations, not an independent audit. The Semgrep Rules License v1.0 limits these rules to internal non-competing use, so redistribution is marked disallowed and the default supervised split excludes them. |
| Snyk `vuln-code-db` | The GitHub repository was checked and was not available. The licensed Snyk vulnerability feed is not scraped. No samples are invented. |
| Project CodeNet | The documentation repository is cloned. Judge verdicts are not vulnerability labels, and the multi-gigabyte archive is not downloaded. No CodeNet file is labeled. |
| Synthetic pairs | Original examples authored for this project. Every record says it is synthetic. |

Child CWE identifiers in Juliet are mapped only when the relationship is a direct parent in the v1 list: CWE-23 and CWE-36 to CWE-22, CWE-80, CWE-81, and CWE-83 to CWE-79, and CWE-259 and CWE-321 to CWE-798. The original identifier is stored in provenance. CWE-328 is not mapped to CWE-327.

Canonical files after preparation:

- `data/raw_dataset.jsonl`
- `data/normalized_dataset.jsonl`
- `data/validated_dataset.jsonl`
- `data/dataset.csv`
- `data/splits/train.jsonl`, `validation.jsonl`, `test.jsonl`
- `data/splits/split_manifest.json`

Reports:

- `reports/dataset_quality_report.json`
- `reports/dataset_statistics.csv`
- `reports/duplicate_report.csv`
- `reports/validation_report.md`

The local counts from the machine that built this checkout are in `DEVELOPMENT_REPORT.md`. Do not treat the planning target of 2,000 samples as a result unless that file shows the count was actually validated.

## Splits

The default grouping key is the source project. OWASP Benchmark is one project. Juliet Java 1.3 is one project. Each synthetic pair is its own project, so the vulnerable and secure versions stay together. A project is not divided across train, validation, and test. Because the public suites are large, the realized ratios can differ from 70/15/15. The manifest records the realized counts and the seed `42`.

Near-duplicate clusters that cross project boundaries are merged before assignment. Exact copies with conflicting labels remain in the validated file, lose supervised eligibility, and keep the previous eligibility value in the record.

The test split must not be used for training, feature selection, or hyperparameter tuning.

## Model

The pretrained repository is `microsoft/codebert-base`. `download_model` saves the configuration, tokenizer, and weights under `models/base/codebert-base`, checks that four languages tokenize, runs a forward pass, and writes `model_manifest.json` with the revision, date, configuration, and license. If that download fails, the script stops. It does not fetch a substitute model.

The classifier is the CodeBERT encoder, a dropout layer, and a linear layer with two outputs. CodeBERT exposes `pooler_output`. If a checkpoint has no pooler, the first token of the last hidden state is used and the choice is stored on the module. The training script records sequences that exceed the maximum length and sequences whose labeled line falls outside the kept tokens. The default maximum length is 256. That value will truncate many benchmark files. Truncation is reported in `reports/truncation_report.jsonl`.

Initial training settings in `config/train.yaml` are a learning rate of `2e-5`, 3 epochs, batch size 8, and weight decay `0.01`. They are experimental settings, not an optimized recipe. Class imbalance uses inverse-frequency loss weights. Checkpoint selection uses validation macro F1. Early stopping watches that score.

## Evaluation

`evaluate` computes accuracy, precision, recall, F1, macro F1, weighted F1, the confusion matrix, false positive rate, false negative rate, per-language scores, per-CWE scores, and mean latency for the models it actually runs. The majority-class baseline predicts the training-split majority label. Future Semgrep, CodeQL, and hybrid comparisons are named in the report and are not implemented.

## Known limitations

- Juliet tests are synthetic and highly repetitive. A model can learn naming and harness cues. NIST has warned against treating Juliet as sufficient evidence of real-world performance.
- OWASP Benchmark test cases share one harness. Holding the suite out as a single project avoids putting variants on both sides of a split, and it also prevents a within-suite generalization estimate.
- Semgrep annotations are not vulnerability ground truth.
- Snyk and CodeNet did not contribute labeled code.
- PHP, Python, and JavaScript coverage in the public sources used here is thinner than Java coverage. The synthetic pairs are the controlled coverage for those languages.
- A maximum length of 256 drops context from long files. The truncation report is part of the experimental record.
- Binary labels are the wrong target for mixed files. Juliet files are split by method for that reason. A whole-file label is used only when the source metadata applies to the file.

## Licensing

The Python project in this repository is MIT licensed. See `LICENSE`. Dataset records keep the license of their source:

- OWASP Benchmark Java: GPL-2.0-only. Derivatives that include that source are under GPL-2.0-only.
- Juliet Java 1.3: public domain in the United States; CC0 1.0 where NIST claims foreign rights.
- Individual SARD cases: use the rights statement on the SARD record. This collector does not replace that statement.
- Semgrep rules: Semgrep Rules License v1.0. Internal research use is the basis for parsing them. The records are marked as not redistributable.
- CodeBERT: the license reported by the Hugging Face model card is stored in `model_manifest.json`. The upstream project distributes the model under the MIT license.
- Synthetic examples: MIT, as part of this repository, and they are not records of real vulnerabilities.

## Reproduction

1. Create the environment with `setup.sh` or `setup.ps1`.
2. Run the commands in the order listed above, omitting `train` until you intend to fine-tune.
3. Compare `data/splits/split_manifest.json` with a second run. The seed and project grouping make the split files identical when the raw records are identical.
4. Read `reports/validation_report.md` before training. Unverified and conflicting records are not training data.
#   w e b s e c - a i  
 