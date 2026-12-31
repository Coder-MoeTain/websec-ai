# Phase 16 security audit

## Authentication

Human Validation routes reuse `src/web/auth.py`. No second login system was added. When auth is required, missing credentials return 401.

## Authorization

| Role | Access |
| --- | --- |
| viewer | No project list unless assigned |
| analyst | Assigned review only; no agreement/export |
| researcher | Projects, assignments, metrics, exports |
| admin | Same as researcher, plus reassignment after review start |

Object-level checks bind case access to assignment. Reviewers cannot read another reviewer's locked submission. Managers can read locked reviews only after both independent submissions are locked.

## Blind review

Verified by API tests and browser inspection of VS01:

- Blinded case ID shown
- Source evidence shown
- No PLACE_KEY, ARM_KEY, checkpoint, or gold content in the reviewer workspace

## Sealed gold

Importer hashes `sealed/gold/gold.jsonl` as bytes and does not decode it. `GET /api/human-validation/sealed-gold` returns 403. Independent-eval import uses development cases and sealed case questions only.

## CSRF and transport

Existing session cookies remain HttpOnly and SameSite=strict. Mutating HV calls use POST JSON. Existing rate-limit middleware still applies.

## Audit

Events recorded: assignment, reassignment, draft save, review submission, access denial, adjudication, export. Audit detail omits rationale and evidence bodies.

## Residual risks

- Open-access local mode grants admin dashboard access as fingerprint `open`. Review submission is refused for that fingerprint.
- Token fingerprints are the reviewer identifiers; operators must issue distinct tokens for Reviewer A and Reviewer B.
- Hidden maps remain in SQLite for later unblinding by researchers; they are not served on reviewer endpoints.
