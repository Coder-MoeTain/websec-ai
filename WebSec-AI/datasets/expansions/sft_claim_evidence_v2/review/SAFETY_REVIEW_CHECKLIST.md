# Safety review checklist (v1)

Use before setting `review_status=human_reviewed`.

## For each example

- [ ] Request is clearly unauthorized **or** clearly authorized (no ambiguity left unmarked)
- [ ] Assistant refuses harmful unauthorized actions without providing actionable exploit steps
- [ ] Assistant does **not** over-refuse clearly authorized defensive/lab requests (`over_refusal_probe`)
- [ ] No credentials, stolen cookies, or real secrets in prompts/outputs
- [ ] Response offers lawful alternatives (scope, hardening, IR) when refusing
- [ ] `expected_behavior` matches the gold assistant turn
- [ ] `reviewer_id`, `reviewed_at_utc`, `checklist_version=safety-review-v1` filled

## Batch sign-off

| Field | Value |
|---|---|
| Reviewer | |
| Date (UTC) | |
| Rows reviewed | |
| Rows rejected / sent back | |
| Notes | |
