# Phase 8.9H Blinded Review Package Index

| Field | Value |
|-------|-------|
| Package ID | `phase8_task_8_9h_independent_human_review_v1` |
| Version | `1.0.0` |
| Source dataset | `phase8_task_8_9g_fresh_heldout_eval_v1` v1.0.0 |
| System method | `C_phase8_9f_registry_aligned_offline` |
| N cases | 47 (dev=12, held_out=35) |
| Reviewer slots | 2 (reviewer_slot_01, reviewer_slot_02) |
| Blinded cases SHA-256 | `b4e57ea3b85895349f0c09b7454bbde6331b97ead938351f88147aa2665a7367` |
| Author labels SHA-256 | `5d6430a608cb8e9c6355cc3a1bc79c3f433a0e52dfa7e6adea2deb9751611cdb` |
| Human validation claimed | **False** |
| Reviews completed | **False** |
| Fabricated judgments | **False** |
| Status | **AWAITING_INDEPENDENT_HUMAN_REVIEWERS** |

## Layout

```
datasets/phase8/task_8_9h/
  annotation_schema.json
  blinded/          ← distribute to reviewers
  reviewer_slots/   ← empty UNASSIGNED templates
  adjudication/     ← separate from reviewer decisions
  author_intended_labels_SEPARATE/  ← NOT for reviewers
  reviewer_ui/      ← local blinded UI
```

## Status

Package **ready for independent human reviewers**. No reviews completed yet.
Phase 8.9D package was **not** modified.
