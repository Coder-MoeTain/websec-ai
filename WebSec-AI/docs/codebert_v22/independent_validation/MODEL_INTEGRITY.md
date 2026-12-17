# V2.2 candidate integrity

The registered seed 42, plus seeds 43 and 44 from the matched 512-token arm,
were verified from checkpoint bytes and read with PyTorch's weights-only
loader on Linux CPU. All are epoch 3, fit on dataset `1.0.0` under the same
grouped split definition. The job ID, training configuration, tokenizer,
label order (`0=secure`, `1=vulnerable`), architecture metadata, and
512-position capability were checked against the archived evidence.

- Seed 42 (registered): `5c0b6b86fb66c801926e613a6ee137ee11ec6d6fa54ea6b43c90498caa4f0f22`
- Seed 43: `c90fd2d09a7d00907ee052168f06d79eedea8eabe794f6607302fc1a890ad88c`
- Seed 44: `7d450ceb332c443d0c73cb45f739106b00f42b4ec387bc5c7ff095a577fc16fc`

The comparison orders recipes and policies by three-seed mean MCC, then
macro-F1, then average precision. The winning pair is `source-512 /
sliding_max`, 512 positions including special tokens and 128 content
tokens of overlap. Seed 42 was prescribed, not chosen for its individual
score. The registered development threshold was not refit or overwritten.
No historical weights, production thresholds, or serving routes were changed.

[Verified machine-readable evidence](../../../reports/codebert_v22/independent_validation/development_evidence.json) ·
[Selection comparison](../../../reports/codebert_v22/selection_comparison.json) ·
[Registry](../../../reports/codebert_v22/model_registry.json)
