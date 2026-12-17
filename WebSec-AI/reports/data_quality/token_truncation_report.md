# Token truncation investigation

Counts are train+validation records that required truncation measurement during prepare (max_length usually 256). truncated_before_focus: full source exceeds window. region_exceeds_window / truncated_after_focus: after vulnerability-region-aware focus cropping, the vulnerable span or sequence still does not fit. These are not test-split metrics and do not imply label leakage by themselves.

## Headline counts (from training summary)

- reported_records: 2119
- truncated_before_focus: 2119
- truncated_after_focus: 2116
- region_exceeds_window: 2116
- focused_records: 2119
- max_length: 256

## Leakage caution

Region-aware cropping uses annotated code_location available for supervised training samples. At inference without locations, cropping must not rely on unavailable GT spans.

## Mitigation options

- **keep_256_with_region_focus** (current_default): Preserve annotated vulnerable region inside 256 tokens when trustworthy locations exist.
- **dynamic_max_sequence_length** (proposed): Raise max length (e.g. 384/512) for long files; requires retrain and VRAM budget.
- **overlapping_windows_at_inference** (partially_implemented): Evaluation already scores overlapping windows for localization; training still uses focused single window.
- **drop_region_truncated** (config_flag): Optional training drop of samples whose vulnerable region still exceeds the window.

Any preprocessing change that alters inputs must be benchmarked with a controlled retrain before adoption. Do not change architecture solely to absorb truncation.
