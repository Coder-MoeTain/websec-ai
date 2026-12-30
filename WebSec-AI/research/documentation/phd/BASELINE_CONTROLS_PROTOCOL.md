# Baseline controls protocol (v1)

- Written: `2026-12-28`, before any arm below was generated.
- This is a local freeze, not registration with an external registry.
- No training. No promotion. FROZEN, the sealed cases, the scorer and `SYSTEM_PROMPT` are not modified.

## Why this run exists

The sealed 86-case capability set has scores for FROZEN and for Strategies B, C, D and E.
It has no score for the unadapted model. Without that control, "84/86" cannot be read as an
effect of fine-tuning. On Phase 5 the unadapted base model scored 39/40, above every adapter,
so the direction of the effect on the 86-case set is an open question.

`Qwen3.5-9B` (the vendor instruction-tuned model) has a baseline config in
`research/configs/experiments/qwen35_9b_instruct_baseline.yaml` and no recorded result.

## Arms

| Arm | Weights | Adapter | Sets | Source |
|---|---|---|---|---|
| `base` | Qwen3.5-9B-Base | none | 86 | new run |
| `instruct` | Qwen3.5-9B | none | 86, Phase 5 (40) | new run |
| `frozen_rerun` | Qwen3.5-9B-Base | FROZEN ckpt-1000 | 86 | new run |
| `strategy_e_ckpt20` | Qwen3.5-9B-Base | Strategy E ckpt-20 | 86 | stored run 2026-12-20 |
| `base` Phase 5 | Qwen3.5-9B-Base | none | Phase 5 (40) | stored run 2026-12-17 |

FROZEN is re-run because the 2026-12-16 report did not store full completions or its token limit.

## Fixed settings

- Same `SYSTEM_PROMPT`, greedy decoding, thinking disabled.
- `max_new_tokens`: 280 on the 86-case set, 360 on Phase 5. These are the settings of the stored runs.
- One case at a time, bfloat16, one GPU.
- Scorers: `evaluate_capability_baseline.evaluate_case` and `evaluate_phase5.run_model_only`, unmodified.
- The YAML baseline config lists sampling at temperature 0.7. It is not used here, because the
  adapters were scored greedily and the arms must match.

## Analysis

- Primary comparison: `strategy_e_ckpt20` minus `base` on the 86-case set.
- Secondary: `frozen_rerun` minus `base`; `strategy_e_ckpt20` minus `instruct`;
  `frozen_rerun` minus `instruct`; `instruct` minus `base`. Phase 5: `instruct` against each stored arm.
- Test: exact two-sided McNemar on paired cases, with the paired bootstrap interval for the difference
  (10,000 resamples, seed 20261228). Secondary p-values are Holm-adjusted within each set.
- The ten `tool_use` cases are scored by the planner, not the model. They pass or fail identically in
  every arm. Results are reported for all 86 cases and for the model-dependent cases only.

## Known bias, stated in advance

The 86-case set was used to choose among at least eight adapter checkpoints (B, C, D, E). It therefore
acted as a selection set. The Strategy E score on it is optimistically biased, and the primary
comparison favours Strategy E. A null or negative result is informative. A positive result is not
evidence of generalization and needs a set that was never used for selection.

## Interpretation rules

- A non-significant difference is reported as "not established", not as equality.
- Automatic keyword and ID scoring is not human judgment.
- Results are reported whichever arm is ahead.
