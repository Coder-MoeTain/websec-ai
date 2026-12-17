# Juliet root-cause analysis

## Primary conclusion

The Juliet failure is best explained as severe distribution shift plus template-header shortcut cues in secure extracts (BadSource/BadSink prose), not as a label-mapping bug. Secure extracts receive higher mean vulnerability scores than vulnerable extracts, producing ROC-AUC < 0.5. This is a model generalization / representation failure on NIST Juliet style, not an evaluation bookkeeping error.

## Summary metrics (unchanged operating point)

- Samples: 259 (secure=39, vulnerable=220)
- Threshold: 0.35 (validation-selected; not tuned on Juliet)
- Confusion: TN=0 FP=39 FN=18 TP=202
- ROC-AUC: 0.27966200466200464 · PR-AUC: 0.7636209113548091
- Mean p_vulnerable: secure=0.7994184310619648 · vulnerable=0.6804473118348555

## Ruled out

- Label reversal relative to POTENTIAL FLAW / FIX conventions (0 mismatches in prior diagnostic).
- Wrong softmax column (p_vulnerable uses index 1 consistently).
- Misaligned prediction arrays vs split order (lengths and labels match).
- Threshold selection on Juliet (threshold comes from validation max-F1).

## Confirmed findings

- Training and evaluation share the same tokenizer class, base model directory, label mapping, and softmax[:,1] contract.
- Juliet records were never present in train/validation (0 Juliet-derived training rows).
- All 39 secure extracts retain BadSource/BadSink template header vocabulary in 39/39 cases.
- 13/39 secure extracts still contain goodG2B* identifiers in the wrapped unit.
- Vulnerable extracts are longer on average and contain the bad() method body with POTENTIAL FLAW.
- Juliet-derived examples in training: 0.
- Training Java is dominated by OWASP Benchmark style, not NIST Juliet templates.
- Zero TEMPLATE GENERATED / POTENTIAL FLAW markers in the training split.
- All secure Juliet records are false positives at the applied threshold (TN=0).
- False negatives concentrate on CWE-79 XSS variants among vulnerable rows.
- False positives concentrate on CWE-327 / CWE-798 secure extracts that still carry BadSink/BadSource headers.
- Juliet secure extracts systematically include template prose describing BadSource/BadSink even when the method itself is a FIX path.
- Training data lacks these template markers, so the model never learned to ignore them.
- Existing full Juliet evaluation skipped overlapping windows (--skip-windows or equivalent).
- Probe of 8 FP/FN-focused records: full vs window agreement=0.5.
- Juliet and training rows are tokenized with the same CodeTokenizer and max_length.
- Juliet extracts commonly truncate under the 256-token window because template headers inflate token count.

## Hypotheses (not confirmed)

- The model may treat BadSink/CWE template headers as vulnerability cues, inflating p_vulnerable on secure extracts.
- Length/CWE imbalance (many long XSS vulnerable samples vs shorter crypto-key secure samples) may contribute to inverted means.
- Class weighting / low threshold (0.35) amplify FPs but cannot alone create ROC-AUC < 0.5; ranking inversion is score-order, not threshold.
- If agreement is high while ranking remains inverted, the failure is not caused by windowing alone.

## Policy

- Labels were not flipped.
- Thresholds were not tuned on Juliet.
- Difficult samples were not deleted to improve metrics.

See `juliet_root_cause_analysis.json` for tokenization examples, FP/FN record IDs, and window probe details.
