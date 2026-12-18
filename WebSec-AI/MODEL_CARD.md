# WebSec-AI model card

## v2 multi-task head

`src/model/multitask.py` keeps one shared encoder and adds four heads: binary classification, ten independent sigmoid CWE outputs, token-span localization, and a confidence logit. Unknown CWE positions are masked in the loss and are not trained as negatives. The confidence head weight is 0 until calibration labels exist. LoRA adapters can be attached and are not trained. No multi-task checkpoint has been produced, so this card does not report a detection score for that model.

The binary head described below is the v1 training path. It also has not been trained on a full run.

## Base model

The encoder is the pretrained checkpoint `RETIRED_CODEBERT_BASE` from Hugging Face. The download manifest records the revision, download date, configuration, file hashes, and the license reported by the model card. That checkpoint is a code and natural-language encoder. It is not a vulnerability detector.

The local copy lives in `models/base/_retired_codebert_base`. Training is not allowed to write into that directory.

## Architecture

- retired binary classifier encoder.
- Dropout, default 0.1.
- Linear classification head with two logits.
- Pooling uses `pooler_output` when the encoder defines a pooler. retired binary classifier does. If `pooler_output` is absent, the classifier uses the last hidden state at the first token and records `cls_token` as the pooling method.

The maximum sequence length is configurable. The initial setting is 256. Sequences longer than that are truncated, and the truncation report lists every training and validation record that was truncated or whose labeled line fell outside the kept tokens.

## Fine-tuning methodology

Fine-tuning is supervised binary classification on the training split. The loss is cross-entropy with inverse-frequency class weights. The optimizer is AdamW. The initial settings are learning rate `2e-5`, weight decay `0.01`, three epochs, batch size 8, and gradient accumulation as set in `config/train.yaml`. Early stopping and checkpoint selection use validation macro F1. The test split is not loaded by the training module.

These settings are a starting point for experiments. They are not a claim about an optimal model.

The device is CUDA when available, otherwise Apple MPS, otherwise CPU.

A fine-tuned checkpoint is written under `models/finetuned/_retired_codebert_vuln`. Until that command has been run, there is no fine-tuned model and no fine-tuned score.

## Training data

The training data are the supervised records in `data/splits/train.jsonl` after schema validation, duplicate checks, and the in-domain leakage-group split. Unverified Semgrep annotations, unlabeled records, exact duplicates with conflicting labels, and the Juliet external suite are not in that split.

See `DATASET_CARD.md` for provenance and bias. Juliet and OWASP Benchmark are constructed suites. Synthetic records are marked synthetic. Checkpoint selection uses validation macro F1. The test protocols are not read during training.

## Intended use

The intended use is research on whether a retired binary classifier encoder can be fine-tuned to separate the vulnerable and secure records in this dataset. The model may be used to study errors by language and CWE.

It is not a security approval tool. A secure prediction does not mean a program is safe. A vulnerable prediction is not, by itself, a vulnerability report.

## Limitations

- The head is binary. It does not identify which CWE is present. CWE-specific scores in evaluation are slices of the binary prediction, not a multi-class model.
- Shortcut learning is likely, especially on Juliet names and on synthetic API names such as `prepareStatement`.
- Long functions are truncated at the configured length.
- The public training mass is mostly Java. Performance on PHP, Python, and JavaScript should be read from the per-language table, not from the pooled score.
- An untrained head, if scored with `--include-untrained-head`, is a random classifier on top of pretrained features. Its metrics are not a baseline in the sense of a tuned model.

## Evaluation

`python -m src.training.evaluate` writes `reports/evaluation_report.md` and `reports/evaluation_results.json`. The majority-class baseline is always computed from the saved splits. Fine-tuned metrics appear only after training has saved a checkpoint. This card does not copy a score that has not been computed.

Comparisons against Semgrep, CodeQL, and a hybrid system are not part of this phase. No superiority claim is made.

## License

The training code is MIT. retired binary classifier's license is recorded in the model manifest from the upstream model card. Dataset licenses are separate and are listed in `DATASET_CARD.md`.
