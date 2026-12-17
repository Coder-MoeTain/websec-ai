# Evaluation protocols

## Separation rule

In-domain, cross-project, external Juliet, language-slice, and leave-one-language-out results are never averaged into a single headline score.

## A. In-domain

- Split: `data/splits/test.jsonl`
- Model: verified fine-tuned `best.pt` (or explicit `--checkpoint`)
- Threshold: validation-selected or explicit; default 0.5 baseline retained in calibration report
- Metrics: accuracy, precision, recall, F1, macro/weighted F1, ROC-AUC, PR-AUC, confusion matrix, FPR, FNR, specificity, balanced accuracy, MCC

## B. Cross-project

- Split: `data/splits/cross_project_test.jsonl`
- Repository-level hold-out constructed by the splitter
- Report sample counts and finetuned metrics separately from in-domain

## C. External Juliet

- Split: `data/splits/external_juliet.jsonl`
- Origin: NIST SARD / Juliet Java subset ingested by this project
- Not used in training
- Java-only; not merged into in-domain

## D. Language slice (not LOLO)

- Files: `data/splits/cross_language/{lang}.jsonl`
- Scores a multilingual-trained checkpoint on language-filtered test rows
- **Must not** be described as leave-one-language-out generalization

## E. Leave-one-language-out (LOLO)

- Planned by `python -m src.training.cross_language_lolo --plan-only`
- Requires an explicitly trained held-out-language checkpoint
- This repository does **not** auto-start LOLO training
- Insufficient target-language data → `INSUFFICIENT_DATA`

## Threshold policy

1. Fit / select thresholds on **validation only**
2. Freeze the threshold
3. Apply to test protocols
4. Always report precision and FPR alongside recall
