# Lab code-review test v1: added arm `source_grounded_v4`

Written 2026-12-30, before this arm was run. The results of the first arms and the agent test of this model on the same
shop (`lab_agent_eval_v1`, 11 of 20 places, 10 false alarms) were already known.

**Model.** Qwen3.5-9B-Base + checkpoint-444 of `qwen35-9b-source-grounded-v4-sft`, chosen earlier by a rule that does
not use the shop. It is run once.

**Unchanged.** The 58 items, answer key, question, scorer, decoding and batch size. The new arm must have the same
item hash and the same prompt hash as the first arms.

**Main measure.** Pairs solved, out of 20. Also the other measures of the protocol.

**Planned comparisons.** base/source_grounded_v4, frozen/source_grounded_v4 and strategy_e/source_grounded_v4: exact
McNemar on item correctness, Holm correction over these three. Results go to `COMPARISON_V4.json`; `COMPARISON.json`
stays as it was.

**Contamination check.** The training file is searched for the shop terms named in the protocol before the run. The run
stops if one is found.

**Limits.** Those of the protocol. In addition, the training set was designed after the first results on this shop were
known, so this is a follow-up test. The training answers use a similar JSON shape, but ask about one named weakness in
Java; this test asks an open question about Node.js.