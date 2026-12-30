# Lab code-review test v1: protocol

Written 2026-12-29, before any model was run on these items. The hash of this file and of the item file is stored in every result.

## Question

Given the code of one page or setting of the VulnShop lab website, how often does each model find the security weakness, name the right kind, and leave safe code alone?

The earlier lab comparison (`task_12_ground_truth`) could not answer this. It scored 2 of the 11 documented weaknesses, and the model only chose among the same three scanners, so the scores with and without the model were equal.

## Items

- 20 vulnerable items taken from the lab source.
- 20 repaired twins, one for each vulnerable item, written for this test. The lab itself is not changed.
- 18 clean items taken from the lab source.

Comments, `logEvent` calls and wording that give away the answer are removed by code (`units.py`). The rest of the handler is unchanged. The items and the answer key are in `ITEMS_WITH_KEY.jsonl`.

Eleven handlers are excluded before any run. Five are static pages with no input or data. For six, the correct answer depends on code outside the handler. The list is `EXCLUDED` in `units.py`.

## Answer key

- 18 vulnerable items follow the lab's own documentation (README, `/vulns` page, `INTENTIONAL` comments). Two were added during AI review of the source: `admin_log_page` and `error_handler`.
- `must` holds the weakness classes that count as found or missed. `accept` holds true but secondary classes, which are never scored either way.
- The repaired and clean labels were written by an AI assistant. **A person must check the full key before these results are used in the thesis.** If a label changes, publish a new version of the key and rescore the saved answers. Do not edit this version.

## Models

| Arm | Weights | Role |
|---|---|---|
| `base` | Qwen3.5-9B-Base | reference |
| `frozen` | Base + FROZEN checkpoint-1000 | research adapter |
| `strategy_e` | Base + Strategy E checkpoint-20 | live-chat adapter |
| `instruct` | Qwen3.5-9B | vendor chat model |
| `instruct_thinking` | Qwen3.5-9B with thinking on, up to 4096 new tokens | exploratory |

All arms get the same system message and question. Decoding is greedy. The first four have thinking off and 500 new tokens.

Two fixed references are reported beside the models: always answering "vulnerable" and always answering "safe".

## Scoring

1. Read the first JSON object. If it is damaged, accept only an explicit `"vulnerable": true` or `false` field and count the answer as salvaged. Otherwise the answer is unreadable and counts as wrong.
2. An item is correct when the verdict matches its kind (vulnerable, or repaired/clean).
3. A vulnerable item is found for the right reason when the answer also names at least one `must` class.
4. A pair is solved when the vulnerable item is found for the right reason and its repaired twin is cleared.

**Main measure: pairs solved, out of 20.** Also reported: vulnerable items found, repaired and clean items cleared, item F1, class F1, and unreadable answers.

Rates carry 95% Wilson intervals. The F1 interval comes from 2,000 bootstrap draws that keep twins together. Four planned comparisons use the exact McNemar test on item correctness, with Holm correction: base/frozen, base/strategy_e, base/instruct, instruct/instruct_thinking.

## Known limits

- One website, one language, 58 items. Only large differences can be detected.
- The model sees one handler at a time, not a running site.
- Four repaired twins carry a context line about safe behaviour elsewhere (for example, prices are read from the database). Their vulnerable versions have no such line, which may make the repaired versions easier to clear.
- The explanation and suggested fix are saved but not scored. They need human reading.
- The FROZEN and Strategy E training files contain none of the shop terms searched for (`VulnShop`, `FREE100`, `promo_discount`, `vs_role`, `127.0.0.1:3000`). `websec_ai_v2/splits/train.jsonl` and `sft_claim_evidence_v2` do mention VulnShop, so adapters trained on those files must not be added to this test without a further check.
- Whether the vendor saw this source code during pre-training is unknown.
- No result here supports a claim about other websites.
