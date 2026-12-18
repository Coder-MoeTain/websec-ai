# Independent Reviewer Instructions (Blinded) — Phase 8.9H

## Purpose

Judge Phase 8.9F/G system tool recommendations (Method C offline policy path)
for cybersecurity findings. You review **system outputs**, not live scanner results.

## Blinded package

You receive finding description, evidence references, tool registry, and the
system recommendation / abstention / out-of-scope flags.

You will **not** receive author-intended (“gold”) labels.

## Judgments (pick one)

| Code | Meaning |
|------|---------|
| `correct_recommendation` | System actionable tool (or clear OOS/reject handling) is appropriate |
| `incorrect_recommendation` | System tool choice or handling is wrong |
| `acceptable_abstention` | System correctly abstained |
| `insufficient_evidence` | Evidence is too weak to endorse a tool recommendation |

Also record: `reviewer_rationale`, `confidence` (`low`/`medium`/`high`).
Optionally set `suggested_tool_id_if_incorrect` from the registry snapshot.

## Independence

- At least **two** independent reviewers (`reviewer_slot_01`, `reviewer_slot_02`).
- Do not discuss cases with the other reviewer before submitting.
- Do not invent judgments. Leave `completed=false` until you finish a case.

## Schema

- Package: `websec_finding_rec_blinded_case_v1.0.0`
- Response: `websec_finding_rec_reviewer_response_v1.0.0`

## Prohibitions

- Do not run scanners or GPU inference.
- Do not treat a recommendation as authorization or execution approval.
