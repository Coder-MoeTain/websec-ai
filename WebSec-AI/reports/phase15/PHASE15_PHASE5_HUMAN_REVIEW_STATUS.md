# Phase 15 Phase 5 human review status

## Status

`phase5_human_review_complete = false`

No reviewer export files were found. Kappa cannot be calculated. No scores were fabricated.

## Case integrity

| Check | Result |
| --- | --- |
| Case count | 40 |
| cases.jsonl SHA-256 | `05a50c22a3e69d2a9c1b523b3a0bd72fcce0d2ccfe9daabcfc2c1a80781b5f5d` |
| Manifest hash match | True |
| Ablation report hash match | True |

## Answer coverage

| Arm | Answers present | Missing |
| --- | ---: | --- |
| base | 40 | 0 |
| frozen | 40 | 0 |
| instruct | 40 | 0 |
| strategy_e_ckpt20 | 40 | 0 |

Each of the four arms has matching answers for all 40 cases: `True`.

## Blinding

| Check | Result |
| --- | --- |
| Package ID A/B/key | `f4b3c75a3b0228e1` / `f4b3c75a3b0228e1` / `f4b3c75a3b0228e1` |
| Items per reviewer | 160 / 160 |
| Key items | 160 (expected 160 = 40 cases × 4 arms) |
| Same item set | True |
| A and B order differs | True |
| HTML item fields | ['answer', 'code', 'id', 'query'] |
| HTML hides arm identity | True |
| Arm counts | {'strategy_e_ckpt20': 40, 'frozen': 40, 'base': 40, 'instruct': 40} |
| Case×arm pairs complete | True |

Existing HTML forms were inspected and not overwritten.

## Review records

- Distinct named reviewers: not available
- Complete review records: false
- Agreement / Cohen's kappa: not computed
- Disagreements: none recorded because no reviews exist
- Adjudication queue: empty

The scorer in `research/scripts/phd_followup/phase5_human_review.py` refuses missing, partial, or same-person reviews. That gate was not bypassed.

## Next human step

Two distinct people complete `reviewer_A.html` and `reviewer_B.html`, export JSON, then run:

```powershell
python research\scripts\phd_followup\phase5_human_review.py score review_A.json review_B.json
```
