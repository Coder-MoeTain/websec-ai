# Juliet raw vs sanitized

Same checkpoint, tokenizer, configuration, and validation-selected threshold (0.35).
Juliet was **not** used for threshold tuning. Historical `evaluation_results.json` is preserved.

| metric | raw | sanitized |
| --- | --- | --- |
| samples | 259 | 259 |
| accuracy | 0.7799227799227799 | 0.6332046332046332 |
| precision | 0.8381742738589212 | 0.9562043795620438 |
| vulnerable recall | 0.9181818181818182 | 0.5954545454545455 |
| secure recall | 0.0 | 0.8461538461538461 |
| macro F1 | 0.43817787418655096 | 0.5719157228108634 |
| ROC-AUC | 0.27966200466200464 | 0.7702797202797204 |
| PR-AUC | 0.7636209113548091 | 0.9497289028945312 |
| FPR | 1.0 | 0.15384615384615385 |
| FNR | 0.08181818181818182 | 0.40454545454545454 |
| TN/FP/FN/TP | 0/39/18/202 | 33/6/89/131 |
| mean p_vuln secure | 0.7994184310619648 | 0.2051240433102999 |
| mean p_vuln vulnerable | 0.6804473118348555 | 0.4110483971678398 |

## Token lengths

- Raw: `{'n': 259, 'mean': 1621.1196911196912, 'min': 442, 'p50': 1702, 'max': 3680, 'truncated_count': 259, 'truncation_rate': 1.0, 'max_sequence_length': 256}`
- Sanitized: `{'n': 259, 'mean': 1267.2741312741314, 'min': 187, 'p50': 1339, 'max': 3265, 'truncated_count': 252, 'truncation_rate': 0.972972972972973, 'max_sequence_length': 256}`

## Checkpoint

- Path: `E:/Projects/WebSec-AI/models/finetuned/_retired_codebert_vuln/best.pt`
- SHA-256: `dbdb28ee31e2c2619ca74f4c72b65cfc5d8a774690aad1e5d58d365e6aa19481`
