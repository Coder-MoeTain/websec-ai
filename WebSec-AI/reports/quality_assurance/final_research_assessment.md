# Final research assessment

Publication ready: **False**

## Executed

- Sanitized Juliet dataset build: True
- Raw vs sanitized full-context eval: True
- Full overlapping-window comparison: False

## Key metrics

`{
  "raw_roc_auc": 0.27966200466200464,
  "sanitized_roc_auc": 0.7702797202797204,
  "raw_macro_f1": 0.43817787418655096,
  "sanitized_macro_f1": 0.5719157228108634
}`

## Conclusion

Juliet evaluation now has a sanitized track that removes labeling artifacts from model inputs. Compare raw vs sanitized ROC-AUC/macro-F1 to measure cue leakage impact. This codebase remains research-grade; it is not publication-ready as a claim of robust detection.

## Integrity

`{
  "historical_evaluation_results_preserved": true,
  "juliet_not_used_for_threshold_tuning": true,
  "difficult_examples_not_deleted": true,
  "training_data_unchanged": true
}`

See also:

- `reports/evaluation/juliet_sanitization_report.md`
- `reports/evaluation/juliet_raw_vs_sanitized.md`
- `reports/evaluation/juliet_window_comparison.md`
