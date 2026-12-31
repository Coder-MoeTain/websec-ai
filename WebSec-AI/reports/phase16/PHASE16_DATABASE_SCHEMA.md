# Phase 16 database schema

Technology: SQLite, matching `src/pilot/passive_jobs.py`. Schema version 1 is applied by `research.human_validation_v1.store.migrate`.

## Tables

### `human_validation_projects`

`id`, `slug`, `name`, `description`, `dataset_version`, `dataset_manifest_hash`, `protocol_version`, `status`, `source_kind`, `n_source_cases`, `import_hash`, `export_status`, `created_at`, `updated_at`

### `human_validation_cases`

`id`, `project_id`, `blinded_id`, `case_version`, `content_hash`, `title`, `description`, `instructions`, `context_json`, `status`

Unique: `(project_id, blinded_id)`

### `human_validation_evidence`

`id`, `case_id`, `kind`, `label`, `body`, `content_hash`

### `human_validation_hidden_maps`

Researcher-side mapping from blinded IDs to source identifiers. Not returned by reviewer case APIs.

### `human_validation_reviewers`

`user_id` (token fingerprint), `display_name`, `role`, `created_at`, `created_by`

### `human_validation_assignments`

`id`, `project_id`, `case_id`, `reviewer_user_id`, `slot` (`A`/`B`/`ADJUDICATOR`), `status`, `assigned_at`, `assigned_by`, `reassignment_reason`, `active`

Unique active slot per case. Unique active reviewer per case.

### `human_validation_reviews`

`id`, `project_id`, `case_id`, `reviewer_user_id`, `decision`, `confidence`, `rationale`, `evidence_references`, `submitted_at`, `review_version`, `content_hash`, `case_hash`, `protocol_version`, `locked`, `is_draft`

Unique: `(reviewer_user_id, case_id, review_version)`

Locked rows are immutable.

### `human_validation_adjudications`

Stored separately from original reviews. Unique one adjudication per case. References both locked review IDs.

### `human_validation_audit_logs`

Assignment, draft save, submission, access denial, adjudication, export. Detail JSON omits rationale and evidence bodies.

### `human_validation_exports`

`id`, `project_id`, `format`, `created_at`, `created_by`, `path`, `content_hash`, `includes_pseudonyms`

## Constraints

- Foreign keys enabled.
- Review submission uses `BEGIN IMMEDIATE`.
- Duplicate locked submissions return HTTP 409.
- Reviewer A and Reviewer B must be different user IDs.
