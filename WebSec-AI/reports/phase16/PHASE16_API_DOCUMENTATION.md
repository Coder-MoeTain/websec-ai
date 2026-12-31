# Phase 16 API documentation

Base path: `/api/human-validation`

Authentication: existing Bearer token or `websec_session` cookie. Roles remain viewer, analyst, researcher, admin.

## Identity

- `GET /me`
- `GET /dashboard`

## Projects

- `GET /projects`
- `POST /projects`
- `GET /projects/{project_id}`
- `GET /projects/{project_id}/statistics`

## Cases

- `GET /projects/{project_id}/cases?page=&page_size=&q=&status=`
- `GET /cases/{case_id}`

Reviewer case payloads contain blinded IDs, evidence, and the caller's own draft/review. They do not contain arm labels, place keys, model identity, or gold answers.

## Assignments

- `POST /reviewers`
- `POST /assignments`
- `GET /assignments/me`
- `GET /projects/{project_id}/assignments`

`POST /assignments` accepts either one slot assignment or `assign_all` with `reviewer_a` and `reviewer_b`.

## Reviews

- `POST /reviews` (`submit=false` saves a draft; `submit=true` locks)
- `GET /reviews/me`
- `GET /reviews/{review_id}`

## Metrics

- `GET /projects/{project_id}/agreement`
- `GET /projects/{project_id}/disagreements`

Final Kappa is withheld while required pairs are incomplete. Edge statuses: `insufficient_samples`, `single_class`, `zero_expected_agreement_denominator`, `missing_reviews`.

## Adjudication

- `GET /adjudications?project_id=`
- `POST /adjudications`

## Exports

- `POST /projects/{project_id}/export` body `{"format":"json"|"csv"}`
- `GET /exports/{export_id}`

## Sealed gold

- `GET /sealed-gold` always returns 403.
