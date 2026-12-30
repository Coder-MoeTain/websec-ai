# Lab agent test v1: protocol

Written 2026-12-29, before the agent was run with any model. `FREEZE.json` stores the hash of this file, the answer key, the stage code and every piece of code the agent reads. A run refuses to start if any of them changed.

## Question

On the VulnShop lab website, how many known weaknesses does the agent find, how many false alarms does it raise, and does that change when only the LLM is changed?

## The agent

| Step | Done by |
|---|---|
| 1. Choose the next tool | LLM (`model_planner_adapter`) |
| 2. Permission check | fixed rules |
| 3. Nmap, ZAP (passive), Nuclei | recorded results of the real run of 2026-12-18 |
| 4. Read every page handler and setting in the source code | LLM (`code_review.py`) |
| 5. Drop a claim whose quoted line is not in the code | fixed rule |
| 6. Second look at each remaining claim | the same LLM |
| 7. Report | fixed rules |
| 8. Confirm or reject each finding | a person |

All arms replay the same recorded scan, so scanner differences cannot affect the comparison. The shop source has not changed since that scan (last change 2026-12-17). No new scan is made.

The agent splits the source by itself (`js_source.py`). It is not told where the weaknesses are. Comments and wording that give answers away are removed first (`shop_key.blind`). The page `/vulns`, which lists the answers, is not shown.

## Arms

| Arm | LLM | Role |
|---|---|---|
| `scanner_only` | none, fixed tool order | reference |
| `base` | Qwen3.5-9B-Base | main |
| `frozen` | Base + FROZEN checkpoint-1000 | main: our trained model |
| `instruct` | Qwen3.5-9B | exploratory |
| `strategy_e` | Base + Strategy E checkpoint-20 | exploratory: our second trained model |

Greedy decoding, thinking off. Up to 500 new tokens for a review, 120 for a second look, 400 for planning.

## Answer key

- 20 known places. Their weakness classes come from the locked key of `lab_code_review_eval_v1`.
- True findings outside those classes or places are listed in `shop_key.ACCEPT`. They count as true claims, not as known places found.
- Anything else is a false alarm.
- The lab's own list has 11 weaknesses. Two of them cannot be found by this agent: outdated components (needs a package check) and missing logging (left out of the question).
- Scanner alerts: the cookie alerts count as finding `session_setup`. ZAP's "Potential XSS" on `/products` counts as a false alarm, because that value is escaped. Header, port and CSRF notes are outside the 20 places and are not counted either way.

The key was written by an AI assistant. **A person must check it before thesis use.**

## Measures

1. **Main: known places found, out of 20**, by the full agent (after steps 5 and 6).
2. False alarms, and precision = true claims / (true claims + false alarms).
3. Weaknesses found from the lab's own list of 11.
4. The same measures without step 6, and without steps 5 and 6, to show what those steps do.
5. Which tools each LLM chose, and how many choices fell back to the fixed order.

Three planned comparisons on the 20 places use the exact McNemar test with Holm correction: scanner_only/base, scanner_only/frozen, base/frozen.

## Known limits

- One website. 20 places can show only large differences between two LLMs.
- The agent reads the source code. This is a review with access to the code, not a test from outside.
- The agent was designed after the first code-review test on this same shop had been read. Steps 5 and 6 answer mistakes seen there, so these numbers may be better than on a new website.
- The review question is the same as in that test. The pieces of code are not identical: the agent adds the helper functions and template lines by itself.
- A second look by the same model is not independent evidence.
