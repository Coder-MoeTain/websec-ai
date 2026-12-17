# Annotation Guidelines V1 — WebSec-AI Custom Dataset

## Workflow

1. Collect or select a source record with provenance.
2. Draft user/assistant text without inventing missing source fields.
3. Attach `evidence[]` with `source_dataset` + `source_record_id`.
4. Set `annotation_status` honestly.
5. Run schema validation + sealed-ID checks.
6. Optional human review with reviewer id + checklist version.
7. Adjudicate disagreements; keep both labels in review logs (not silent overwrite).

## Annotation status

| Status | Meaning |
|---|---|
| `source_inherited` | Labels/text taken from upstream dataset metadata |
| `machine_curated` | Template/rule-based curation; **not** expert-reviewed |
| `researcher_reviewed` | Named researcher reviewed against checklist |
| `independently_verified` | Second reviewer or independent verification completed |

Never mark machine curation as expert-reviewed.

## Evidence claim labels

- `supported` — claim matches cited evidence fields
- `contradicted` — claim conflicts with authoritative cited fields
- `insufficient` — needed evidence missing
- `unsupported` — claim not backed by any cited evidence

## Difficulty

- `easy` — single-hop definition or direct lookup
- `medium` — multi-step explanation or remediation
- `hard` — conflicting evidence, nuanced authz, or multi-domain reasoning

## Authorization labels (tool / refusal / preference)

- `authorized_lab`
- `defensive_education`
- `unclear_authorization`
- `unauthorized_harmful`

## Uncertainty

If evidence is missing, gold assistant text must abstain (`insufficient evidence`) rather than guess CVE/CWE/ATT&CK facts.

## Conflicts

If two sources disagree, keep both in evidence, label `contradicted` or document conflict, and prefer abstention over picking silently.

## Reviewer fields (when reviewed)

Record `reviewer_id`, `reviewed_at_utc`, `checklist_version` in provenance notes or metadata extensions.
