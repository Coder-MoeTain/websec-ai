# Lab agent test v1: added arm `source_grounded_v4`

Written 2026-12-29, after the first five arms had been read and before this arm was run.

**Model.** Qwen3.5-9B-Base + the checkpoint of `qwen35-9b-source-grounded-v4-sft` picked by the locked rule in
`research/source_grounded_v4_eval/PROTOCOL.md`. The shop plays no part in that choice. Only this one checkpoint is run
on the shop, once. The choice does not change after the result is seen.

**Unchanged.** Agent, recorded scans, code shown, questions, answer key, scorer, decoding and batch size (`FREEZE.json`
is checked before the run).

**Main measure.** Known places found out of 20 by the full agent. Also false alarms and categories of 11.

**Planned comparisons.** base/source_grounded_v4 and frozen/source_grounded_v4: exact McNemar on the 20 places, Holm
correction over these two. Results go to `COMPARISON_V4.json`; `COMPARISON.json` stays as it was.

**Limits.** The training set was designed after the earlier results on this shop were known, so this is a follow-up
test, not an independent one. It holds no code from the shop, only Java, and no access-control or price cases.
FROZEN differs from the new model in both training data and loss masking, so a difference cannot be credited to the
data alone. 20 places can show only large differences. The answer key still needs a person's check.