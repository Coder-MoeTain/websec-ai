# CodeBERT V2.2 model card

**Status: research only.** The exact selected SHA-256, epoch, job,
tokenizer digests, dataset and threshold are in the
[model registry](../../reports/codebert_v22/model_registry.json).

Selected checkpoint: `5c0b6b86fb66c801926e613a6ee137ee11ec6d6fa54ea6b43c90498caa4f0f22`,
epoch 3, seed 42. The policy is 512-token overlapping max (128-token
overlap), threshold `0.3524026423692703`.

**Purpose.** Classify supplied source text as secure or vulnerable under
the corpus's binary label definition. Class `1` means vulnerable and `0`
means secure under that definition. This is a CodeBERT classifier,
not an exploit runner, proof of security, vulnerability confirmation,
data-flow engine, or CWE classifier.

**Training.** Microsoft CodeBERT (RoBERTa, hidden size 768, two logits,
pooler output), all weights fine-tuned. Dataset `1.0.0` was repartitioned
among known project and clone groups. Six separately seeded fine-tuning
runs share the same fitting and selection cohorts. Only
recorded benchmark/SARD and synthetic labels are available locally.

**Use.** Analyze snippets or files supplied as text, using only the pinned
policy and matching calibration. Inspect advisory window scores with their
context; require human or independent static evidence before acting.
A low score does not establish that the submitted code is safe.

**Limits.** Dataset source and language are confounded. Rust and other
unseen languages are unsupported as performance claims even when the file
fallback can tokenize them. No independent Java, PHP, Python, or JavaScript
rates are available. The project-labeling audit cannot prove global clone
or upstream pretraining-corpus disjointness. Native Windows scoring is not
qualified, and the historical production rollback checkpoint is missing.

[Experiments](EXPERIMENTS.md) · [Calibration](CALIBRATION.md) ·
[Independent evaluation gate](INDEPENDENT_EVALUATION.md) ·
[Model integrity](MODEL_INTEGRITY.md) · [Technical guide](TECHNICAL_GUIDE.md)
