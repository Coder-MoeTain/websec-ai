# Final research limitations

Status: research prototype with honest negative external evidence. **Not publication-ready** as a claim of robust vulnerability detection.

## Confirmed limitations

1. **Juliet external generalization failure**  
   ROC-AUC ≈ 0.28 with secure mean p_vulnerable (0.80) > vulnerable mean (0.68). Labels, probability column, and ROC math are correct. Primary explanation: distribution shift + Juliet template-header cues (BadSource/BadSink prose retained in secure extracts). See `reports/evaluation/juliet_root_cause_analysis.md`.

2. **Cross-project n=98 is a subset of in-domain test**  
   Useful as a project holdout check, not as an independent external corpus. Do not pool with in-domain as if independent.

3. **Partially verified CVE rows (2230)**  
   Previously labeled `real_world_records`. They are held-out partially verified CVE/MLVD pairs, not confirmed incident ground truth, and are excluded from supervised training.

4. **Token truncation**  
   2119 train/val rows truncate at 256; 2116 still exceed after focus crop. 384/512 experiment configs exist but have **no completed training results**. Default remains 256.

5. **LOLO not executed**  
   Java/PHP/Python planned; JavaScript INSUFFICIENT_DATA. Language-slice scores must not be described as LOLO or cross-language generalization.

6. **Operating threshold 0.35**  
   Validation-selected for F1; elevates recall and FPR. Does not create ROC-AUC < 0.5 (ranking issue is score-order).

7. **Overlapping-window Juliet eval**  
   The recorded Juliet protocol run skipped windows. A small diagnostic probe may be present in the root-cause report; full-suite window re-eval was not automatically launched.

## What is ruled out

- Juliet label reversal
- Wrong softmax class index
- Misaligned prediction arrays
- Threshold tuning on Juliet

## What is not claimed

- Superiority to Semgrep/CodeQL
- Real-world incident detection performance
- Cross-language generalization
- That packaging ZIPs include `best.pt` by default
