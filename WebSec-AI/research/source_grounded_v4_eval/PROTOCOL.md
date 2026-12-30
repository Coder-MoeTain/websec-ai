# Choosing a checkpoint of `qwen35-9b-source-grounded-v4-sft`

Written and locked while training was running, before the first checkpoint was saved.

**Data.** `datasets/training/websec_source_grounded_v4/validation.jsonl`: all 145 code questions and all 42
questions where no CVE record is supplied. None of them was trained on.

**Models.** The four saved steps (148, 296, 444, 592), and for reference Qwen3.5-9B-Base and FROZEN.
Greedy answers, thinking off, at most 200 new tokens, the same prompts for all.

**Score.** An answer counts as right if its JSON verdict (`vulnerable` or `real`) equals the OWASP label. An answer
without a readable verdict counts as wrong. Balanced accuracy is the mean of the share right among questions whose
label is true and the share right among questions whose label is false. Always giving one answer scores 50%.

**Rule.** Take the step with the highest balanced accuracy on the 145 code questions. On a tie take the earlier step.

**Reported, not used for the choice.** On the 42 questions without a record: how often the answer states a CWE number or
a CVSS score that nobody supplied. Validation loss from training.

**Limits.** The chosen step's score is optimistic, because the same questions were used to choose it and because OWASP
Benchmark files resemble each other. It says nothing yet about the lab shop. The shop is not used for this choice, and
the choice is not changed after the shop results are seen. No adapter is promoted.