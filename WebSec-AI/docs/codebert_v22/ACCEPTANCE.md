# CodeBERT V2.2 release decision

**Research evaluation only. Not eligible for production.**
See the [model card](MODEL_CARD.md) and
[registry](../../reports/codebert_v22/model_registry.json) for the exact
checkpoint, dataset `1.0.0`, policy and bound threshold.

- **Dataset and leakage — PARTIAL.** Audited and repartitioned development
  samples with zero measured known-project or exact/near-clone role
  overlap. Coarse structural matches remain; no external repository or
  pretraining overlap claim is supported.
- **Three seeds — VERIFIED.** Six controlled fits completed. The
  [comparison report](EXPERIMENTS.md) records the mean and sample
  deviation rather than cherry-picking the strongest seed.
- **Calibration and Linux inference — VERIFIED.** Exact threshold and
  confusion counts reproduced in a fresh CUDA process. CPU/CUDA agreed
  on four short/long and both-decision fixtures; maximum score delta
  `8.94e-8`. The real opt-in endpoint passed CPU and CUDA smoke tests.
- **Precision and false positives — LIMITATION.** The registered
  development threshold caught 156/166 positives but flagged 58/114
  negatives. This is not a suitable basis for production approval.
- **Independent repository evaluation — BLOCKED.** The adapter, fixtures,
  and holdout contract are present. No complete custodian prior-use
  inventory or fresh reviewed labels were available. The historical test
  split remained untouched by this study. No independent language/CWE
  metrics exist.
- **Production and rollback — BLOCKED.** The existing weights and
  threshold hashes are unchanged. The production resolver's live-binding
  assertion still fails with checkpoint/config mismatch. The approved
  December 10 weights are missing. Neither the new route nor the research
  package is enabled in the live console.
- **Windows native — NOT QUALIFIED.** Only documented Linux CPU/CUDA
  behavior is within the compatibility claim.

The [reproducibility manifest](../../reports/codebert_v22/reproducibility_manifest.json)
is a research evidence package, not a release approval. A fresh blinded
holdout, acceptance limits agreed before labels are opened, and verified
production rollback remain necessary before revisiting promotion.

[Verification evidence](../../reports/codebert_v22/verification.json)
records 70 isolated Linux tests passing. One live-lineage assertion
was excluded from that batch, run separately with the actual artifacts,
and failed as described above. No independent corpus or native Windows
inference test was run.
