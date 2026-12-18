# Validation threshold calibration

Thresholds were selected using the validation split only. The test split was not used.

- Checkpoint: `E:/Projects/WebSec-AI/models/finetuned/_retired_codebert_vuln/best.pt`
- SHA-256: `dbdb28ee31e2c2619ca74f4c72b65cfc5d8a774690aad1e5d58d365e6aa19481`
- Validation samples: 443

## Selections

- **default_0_5**: threshold=0.5 precision=0.8333333333333334 recall=0.32558139534883723 f1=0.4682274247491639 FNR=0.6744186046511628 FPR=0.06140350877192982
- **max_validation_f1**: threshold=0.35 precision=0.5697674418604651 recall=0.9116279069767442 f1=0.7012522361359571 FNR=0.08837209302325581 FPR=0.6491228070175439
- **recall_constrained**: threshold=0.35 precision=0.5697674418604651 recall=0.9116279069767442 f1=0.7012522361359571 FNR=0.08837209302325581 FPR=0.6491228070175439

## Caution

High recall alone is not good detection; inspect precision and FPR.
