# Token truncation experiment plan

Default max_sequence_length remains **256** until validation evidence supports a change.

Selection policy: Compare on validation metrics only. Do not change the default configuration until validation results support the change. Never select using test performance.

Compare: validation_macro_f1, vulnerability_recall, precision, false_positive_rate, false_negative_rate, gpu_memory_peak_mb, training_time_seconds, truncation_rate

| experiment | length | status | config |
| --- | --- | --- | --- |
| truncation_256 | 256 | PENDING | `config/experiments/truncation/truncation_256.yaml` |
| truncation_384 | 384 | PENDING | `config/experiments/truncation/truncation_384.yaml` |
| truncation_512 | 512 | PENDING | `config/experiments/truncation/truncation_512.yaml` |

Auto-train: **False**
