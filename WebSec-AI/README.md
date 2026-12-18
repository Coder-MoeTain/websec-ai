# WebSec-AI

WebSec-AI is a research codebase for a domain-specific model that classifies web-application source code as vulnerable or secure. This first phase builds a versioned dataset, checks it, and prepares Microsoft retired binary classifier for supervised fine-tuning. Downloading retired binary classifier does not produce a trained security model.

The initial task is binary classification. v2 adds a ten-CWE multi-label head, a schema migration, and linear baselines. No result in this repository claims that a fine-tuned model is better than a static-analysis tool.

A fine-tuned checkpoint may exist under `models/finetuned/_retired_codebert_vuln/best.pt`. Always verify it (`python -c "from src.training.checkpoint_verify import verify_checkpoint; print(verify_checkpoint()['ok'])"`) before claiming evaluation results. Language-slice scores are not leave-one-language-out generalization. Cross-project metrics are a project-level holdout **subset of the in-domain test**, not an independent external dataset. The legacy count `real_world_records: 2230` means **partially verified CVE-related** rows held out of supervised training — not confirmed incident ground truth.

Export checkpoint provenance (weights optional):

```powershell
python -m src.packaging.checkpoint_export
python -m src.packaging.checkpoint_export --include-weights
```

Do not claim the source ZIP includes `best.pt` unless that file was explicitly packaged.

## V12 passive and static assessments

See the [V12.3 production acceptance report](docs/V12_3_PRODUCTION_ACCEPTANCE_REPORT.md)
for the current release decision and open gates, the
[V12.2 baseline](docs/V12.2-READINESS.md) for prior evidence, and the
[operating guide](docs/V12.1-OPERATIONS.md) for deployment, configuration,
backup, and restore.

The **Assessments** console inventories source routes, processes saved traffic and
passive ZAP evidence, and correlates it with local static analysis and verified
retired binary classifier predictions. Its separate worker persists jobs, results, and audit history.
It never generates target traffic or runs active tests. See the [V12 setup, architecture,
and recovery guide](docs/V12-PASSIVE.md).

## V11 research increment

See the [repository audit](docs/V11-AUDIT.md) and [deployment and recovery guide](docs/V11-DEPLOYMENT.md).
The December 10 binary checkpoint has a freshly calibrated threshold of `0.45`
and a separate held-out evaluation. The model remains experimental; the console
does not orchestrate active scans.

## Local lab evidence

The Pilot tab displays existing OWASP ZAP session evidence and exports JSON,
HTML, or Markdown. See [lab setup, architecture, and import instructions](src/pilot/zap/README.md).
The dashboard does not initiate scans. The separate pilot recorder can score
operator-supplied source snippets only when the checkpoint and its threshold
binding verify.
See the [implementation and verification report](src/pilot/zap/IMPLEMENTATION_REPORT.md)
for the tested workflow and remaining blockers.

## v2 status

WebSec-Dataset v1 is frozen under `data/v1/` and is not overwritten. The working validated file currently has **2,808** records after an audited SARD expansion (+111 PHP cases). JSONL integrity passes with **0** malformed records (`python -m src.dataset.integrity`). v2 migration writes `data/v2/records.jsonl` without inventing samples. The 12,000-record target was not met. Python and JavaScript still have no independent supervised records. CWE-798 has no in-domain test rows. Neural fine-tuning has not been run. Exact counts and the readiness matrix are in `DEVELOPMENT_REPORT.md` and `reports/dataset/`.

```bash
python -m src.dataset.integrity
python -m src.dataset.collect --expand-sard-only
python -m src.dataset.collect --config configs/collection.yaml
python -m src.dataset.migrate
python -m src.dataset.quality
python -m src.dataset.coverage_matrix
python -m src.dataset.split --config configs/experiments.yaml
python -m src.training.train_multitask
python -m src.evaluation.run_all
python -m src.evaluation.statistics
python -m src.evaluation.ablation
```

`train_multitask` writes a manifest and does not train unless `--execute --max-steps` is passed. `run_all` fits majority, TF-IDF logistic regression, and TF-IDF linear SVM baselines. It does not train retired binary classifier.

## Hardware

Dataset preparation runs on CPU. Training selects the device in this order: NVIDIA CUDA, Apple MPS, then CPU. An NVIDIA GPU is not required.

On Windows with an NVIDIA GPU (including RTX 50-series / Blackwell), install the CUDA 12.8 PyTorch wheel. The CPU-only torch build cannot use the GPU even when `nvidia-smi` works.

## Layout

- `src/dataset` collects, generates, validates, and splits records.
- `src/model` downloads retired binary classifier and defines the classifier, tokenizer, and inference wrapper.
- `src/training` fine-tunes and evaluates. Nothing in setup starts a training run.
- `src/web` is the FastAPI research console (Overview, Dataset, Train, Evaluate, Detect).
- `config/default.yaml` holds dataset and source settings.
- `config/model.yaml` and `config/train.yaml` hold model and training settings separately from the Python code.
- `models/base/_retired_codebert_base` is reserved for the untouched pretrained checkpoint.
- `models/finetuned/_retired_codebert_vuln` is reserved for fine-tuned checkpoints.

## Environment

Python 3.11 or 3.12.

macOS or Linux:

```bash
bash setup.sh
source .venv/bin/activate
```

Windows with NVIDIA GPU (default):

```powershell
.\setup.ps1
.\.venv\Scripts\Activate.ps1
```

Windows CPU-only:

```powershell
.\setup.ps1 -CpuOnly
.\.venv\Scripts\Activate.ps1
```

Pinned packages are in `requirements.txt`. For GPU machines, torch must come from the CUDA index:

```powershell
pip install torch --index-url https://download.pytorch.org/whl/cu128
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
python -m src.training.threshold_calibration --device auto --min-recall 0.6
python -m src.training.evaluate --require-checkpoint --checkpoint models/finetuned/_retired_codebert_vuln/best.pt
python -m src.training.cross_language_lolo --plan-only
python -m src.reporting.dataset_quality_report
python -m src.reporting.token_truncation_audit
```

Checkpoint management:

```powershell
python -c "from src.training.checkpoint_verify import verify_checkpoint; import json; print(json.dumps(verify_checkpoint(), indent=2))"
```

Thresholds are selected on the **validation** split only. Reproducibility notes: `reports/experiments/reproducibility_guide.md`. Protocol definitions: `reports/quality_assurance/evaluation_protocols.md`.

The [research baseline study](docs/RESEARCH_BASELINE_STUDY.md) audits the frozen
split and compares a train-majority baseline, a source/language-only control,
and TF-IDF on raw code. It reports paired, group-bootstrap intervals and
documents what still needs independent validation.
The [research follow-up](docs/RESEARCH_FOLLOWUP.md) adds a syntax-only ablation,
a comparison against verified archived retired binary classifier predictions, cross-platform
replication, and a blinded manifest gate for an independent holdout.
The [collection-shift study](docs/RESEARCH_COLLECTION_SHIFT.md) tests raw and
syntax-only models with entire benchmark families withheld and quantifies the
limited overlap between their training populations.
The [confirmatory workflow](docs/RESEARCH_CONFIRMATORY_WORKFLOW.md) freezes the
study, seals predictions before label release, and scores only the registered
cohort. It is tested on fixtures; the real independent study remains blocked
on custodian-reviewed data and provenance.

### Research console (UI)

The FastAPI research console covers readiness, dataset coverage, confirmed full fine-tuning, evaluation, and detect. It never starts training on launch.

On the **Train** page, enter a positive whole number in **Epochs** to set the
limit for the next run. Leave it blank to use the 10-epoch default
(`training_defaults.epochs` in `config/default.yaml`). The
equivalent CLI option is `python -m src.training.train --epochs 5`. Early
stopping and smoke step limits can still end a run sooner. The run's epoch
limit is recorded with its checkpoints, leaving the historical recipe in
`config/train.yaml` intact. Training can replace the checkpoint at its configured
output path. If it does, calibrate the new checkpoint before using it for
detection; the old threshold remains bound to the old checkpoint.

API access requires a bearer token (roles: viewer / analyst / researcher / admin):

```powershell
$env:WEBSEC_API_TOKEN = "<long-random-token>"
python -m src.web --host 127.0.0.1 --port 8765
```

Open `http://127.0.0.1:8765`, paste the same token into the auth gate, or send `Authorization: Bearer …`. Health endpoints under `/health/*` remain unauthenticated. Binding to a non-loopback address requires `WEBSEC_ALLOW_PUBLIC_BIND=1` and configured tokens. Production artifacts and gate status live under `reports/production/`. Full fine-tune from the Train page requires an explicit confirm dialog; smoke runs use `--max-steps` via the UI.

`download` and `collect` continue after a source fails. The failure is written to `data/source_manifest.json`. `collect` downloads anything that is not already present, then parses it.

Training reads only `data/splits/train.jsonl` and `data/splits/validation.jsonl`. It does not read `test.jsonl`, `external_juliet.jsonl`, or the cross-project test. Evaluation reads those protocols separately and does not average them. A frozen-encoder head is a different run: `python -m src.training.train --freeze-encoder`. A short debugging run is available:

```bash
python -m src.training.train --max-steps 2 --device cpu
```

That run is an integration check. It is not a research result. Evaluation writes a majority-class baseline for every protocol that has enough independent labels. It scores a frozen-encoder head only when `models/finetuned/_retired_codebert_vuln/classification_head/head.pt` exists, and a fine-tuned checkpoint only when `models/finetuned/_retired_codebert_vuln/best.pt` exists. Neither file is created by setup or by evaluation.

```bash
python -m src.training.readiness
```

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
- `data/splits/train.jsonl`, `validation.jsonl`, `test.jsonl` for the in-domain protocol
- `data/splits/external_juliet.jsonl` for the Juliet external suite
- `data/splits/cross_project_test.jsonl` and `data/splits/cross_language/` for the other protocols
- `data/splits/split_manifest.json` and `data/splits/placement_exceptions.jsonl`

Reports:

- `reports/dataset_quality_report.json`
- `reports/dataset_statistics.csv`
- `reports/duplicate_report.csv`
- `reports/validation_report.md`

Current counts are in `reports/dataset_statistics.csv`, `reports/dataset_quality_report.json`, and `data/splits/split_manifest.json`. `DEVELOPMENT_REPORT.md` describes the earlier build and is not the count after the protocol revision. Do not treat the planning target of 2,000 samples as a result.

## Splits

The in-domain split used for training is stratified by language and CWE. A leakage group stays intact. The group joins a family or pair, an OWASP test case, a SARD case, and any exact, structural, or near-duplicate cluster. OWASP Benchmark test cases are separate groups, so the suite is not forced entirely into training. Related samples are not divided to make the counts closer to 70/15/15. When a group does not fit a split, `data/splits/placement_exceptions.jsonl` records that the split was left short.

Four protocols are written:

- In-domain train, validation, and test. Training and checkpoint selection use only the first two.
- Cross-project: whole NIST SARD cases are reserved for `cross_project_test.jsonl` as a **subset of the in-domain test** (project-level holdout). It is not an independent external dataset; keep metrics separate from in-domain. OWASP Benchmark is one suite, so it cannot be held out as a project and still be used for training. Synthetic pairs are authored scenarios, not independent projects.
- Cross-language: `data/splits/cross_language/<language>.jsonl` is that language's in-domain test slice (not LOLO). A slice with too few records, one class, or only synthetic examples is not scored.
- External Juliet: `external_juliet.jsonl`. Its metrics are not merged with the in-domain test. Current fine-tuned ROC-AUC on Juliet is below 0.5 (ranking inversion); see `reports/evaluation/juliet_root_cause_analysis.md`.

The seed is `42`. The test split must not be used for training, feature selection, or hyperparameter tuning.

## Model

The pretrained repository is `RETIRED_CODEBERT_BASE`. `download_model` saves the configuration, tokenizer, and weights under `models/base/_retired_codebert_base`, checks that four languages tokenize, runs a forward pass, and writes `model_manifest.json` with the revision, date, configuration, and license. If that download fails, the script stops. It does not fetch a substitute model.

The classifier is the retired binary classifier encoder, a dropout layer, and a linear layer with two outputs. retired binary classifier exposes `pooler_output`. If a checkpoint has no pooler, the first token of the last hidden state is used and the choice is stored on the module. Before training, the script measures how many tokens each training and validation record would use. When a file does not fit, the kept window is centered on the labeled lines. A labeled region that itself exceeds the window is recorded and is not padded with invented context. Overlapping line windows are configured by `window_stride_lines`. Evaluation compares a single truncated window with the max vulnerable probability across those windows and records whether a positive window covers the labeled lines.

The default maximum length is 256. That value will truncate many benchmark files. The measurement is written to `reports/truncation_report.jsonl` and `reports/truncation_summary.json` when training runs.

Initial training settings in `config/train.yaml` are a learning rate of `2e-5`, 3 epochs, batch size 8, and weight decay `0.01`. They are experimental settings, not an optimized recipe. Class imbalance uses inverse-frequency loss weights. Gradient accumulation applies the final short window and divides by the number of microbatches actually accumulated. The learning-rate schedule counts those optimizer updates. Checkpoint selection uses validation macro F1. Early stopping watches that score. Each checkpoint stores the tokenizer path, model configuration, seed, and library versions in `reproducibility.json`. The files in `models/base/_retired_codebert_base` are hashed before and after training and must not change.

## Evaluation

`evaluate` computes accuracy, precision, recall, F1, macro F1, weighted F1, the confusion matrix, false positive rate, false negative rate, per-language scores, per-CWE scores, expected calibration error, a bootstrap interval for macro F1, and mean latency for the models it actually runs. A language or CWE slice that is too small, missing a class, or made only of synthetic examples is reported as insufficient and is not given a headline score. When two predictors have both been scored on the same protocol, the report adds McNemar's test. The majority-class baseline predicts the training-split majority label. The original retired binary classifier encoder with a trained classification head is scored only from `head.pt`. The fine-tuned encoder is scored only from `best.pt`. Future Semgrep, CodeQL, and hybrid comparisons are named in the report and are not implemented.

## Known limitations

- Juliet tests are synthetic and highly repetitive. A model can learn naming and harness cues. NIST has warned against treating Juliet as sufficient evidence of real-world performance.
- OWASP Benchmark test cases share one harness. Separating test cases estimates within-suite generalization and does not estimate generalization to another project. Project-level separation of that suite is impossible.
- Semgrep annotations are not vulnerability ground truth.
- Snyk and CodeNet did not contribute labeled code.
- PHP, Python, and JavaScript now include additional authored pairs and, where the SARD API returned them, additional metadata-labeled cases. Python and JavaScript still have no independent project that can be held out. Those cross-project and cross-language scores are marked insufficient.
- CWE-502, CWE-918, CWE-287, and CWE-862 are still carried mainly by authored pairs. The SARD search did not add Java cases for those four identifiers in this run. CWE-798 remains absent from the in-domain test; Juliet still holds those Java cases in the external file.
- A maximum length of 256 drops context from long files. The truncation report is part of the experimental record.
- Binary labels are the wrong target for mixed files. Juliet files are split by method for that reason. A whole-file label is used only when the source metadata applies to the file.

## Licensing

The Python project in this repository is MIT licensed. See `LICENSE`. Dataset records keep the license of their source:

- OWASP Benchmark Java: GPL-2.0-only. Derivatives that include that source are under GPL-2.0-only.
- Juliet Java 1.3: public domain in the United States; CC0 1.0 where NIST claims foreign rights.
- Individual SARD cases: use the rights statement on the SARD record. This collector does not replace that statement.
- Semgrep rules: Semgrep Rules License v1.0. Internal research use is the basis for parsing them. The records are marked as not redistributable.
- retired binary classifier: the license reported by the Hugging Face model card is stored in `model_manifest.json`. The upstream project distributes the model under the MIT license.
- Synthetic examples: MIT, as part of this repository, and they are not records of real vulnerabilities.

## Reproduction

1. Create the environment with `setup.sh` or `setup.ps1`.
2. Run the commands in the order listed above, omitting `train` until you intend to fine-tune.
3. Compare `data/splits/split_manifest.json` with a second run. The seed and project grouping make the split files identical when the raw records are identical.
4. Read `reports/validation_report.md` before training. Unverified and conflicting records are not training data.
