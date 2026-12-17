# Validation threshold diagnosis

Validation only. Test and Juliet were not used for selection.

| metric | thr=0.35 | thr=0.5 |
| --- | --- | --- |
| precision | 0.5568513119533528 | 0.562874251497006 |
| vulnerable recall | 0.8883720930232558 | 0.8744186046511628 |
| secure recall | 0.3333333333333333 | 0.35964912280701755 |
| macro F1 | 0.5740012238832066 | 0.5857642435936934 |
| FPR | 0.6666666666666666 | 0.6403508771929824 |
| FNR | 0.11162790697674418 | 0.12558139534883722 |

Label counts: `{'secure': 228, 'vulnerable': 215}`

Notes:
- Threshold 0.35 was selected to maximize validation F1 and trades higher recall for higher FPR.
- Threshold 0.5 is the default decision boundary; compare side-by-side on validation only.
- Class weighting during training can shift score mass toward the vulnerable class; this is a hypothesis for elevated FPR, not a Juliet-tuned claim.
