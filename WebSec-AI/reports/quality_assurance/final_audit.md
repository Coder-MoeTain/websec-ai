# WebSec-AI Final Audit — Research Quality Pass (2026-11-30)

## Checkpoint verification

| Field | Value |
|-------|-------|
| Path | `models/finetuned/_retired_codebert_vuln/best.pt` |
| Present | yes |
| SHA-256 | `dbdb28ee31e2c2619ca74f4c72b65cfc5d8a774690aad1e5d58d365e6aa19481` |
| Verification | **ok** (`reports/quality_assurance/checkpoint_verification.json`) |
| Training job (summary) | `train-20261129T144822Z-eef4a7f4` |

## Evaluation executed (evidence)

| Field | Value |
|-------|-------|
| Evaluation ID | `eval-20261130T030819Z-1659b04c` |
| Threshold | **0.35** (validation max-F1; not tuned on test) |
| In-domain samples | 454 |
| Finetuned status | **scored** |
| Macro F1 | 0.5981 |
| Recall | 0.8916 |
| Precision | 0.6218 |
| False negatives | 27 |
| FNR | 0.1084 |
| FPR | 0.6585 |
| Specificity | 0.3415 |

Cross-project (n=98): macro F1 0.8389, recall 0.9710, FN 2.  
Juliet external (n=259): macro F1 0.4382, recall 0.9182, FN 18.  
Language slices: php/java/python EVALUATED; javascript INSUFFICIENT_DATA (n=14).  
LOLO: planned only — **no LOLO checkpoints trained** (not claimed).

Overlapping-window localization was skipped in this run (`--skip-windows`) for runtime; classification metrics remain valid.

## Threshold calibration (validation)

- Default 0.5 retained as baseline in `reports/evaluation/threshold_calibration.json`
- Max validation F1 threshold: **0.35**
- Recall-constrained (≥0.6) also selected 0.35 on this grid
- High recall at 0.35 trades off high FPR — reported explicitly

## Deliverables written

- `reports/quality_assurance/initial_audit.md`
- `reports/quality_assurance/evaluation_protocols.md`
- `reports/quality_assurance/final_audit.md`
- `reports/quality_assurance/checkpoint_verification.json`
- `reports/data_quality/dataset_quality_report.{json,md}`
- `reports/data_quality/token_truncation_report.{json,md}`
- `reports/experiments/reproducibility_guide.md`
- `reports/evaluation/threshold_calibration.{json,md}`
- `reports/evaluation/cross_language_lolo_plan.json`

## Research-readiness assessment

**Suitable for rigorous internal experimentation and transparent IEEE-style reporting of binary retired binary classifier fine-tuning on this dataset**, with these caveats:

1. High FPR at the recall-oriented threshold must be discussed; do not claim balanced detection.
2. Language-slice scores ≠ LOLO generalization.
3. Truncation remains severe (~2119 train/val affected at 256 tokens).
4. Partially verified / synthetic evidence must stay separated from confirmed GT claims.
5. Localization window metrics were not regenerated in the latest eval run.

This is **not** automatically publication-ready as a claim of real-world superiority over static analysis.
