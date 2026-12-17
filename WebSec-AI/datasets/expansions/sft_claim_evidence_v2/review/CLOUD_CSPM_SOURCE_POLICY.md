# Cloud / CSPM source policy

## Allowed sources (examples)

- Lab IaC / cloud scanner outputs you are authorized to use
- Public control frameworks mapped with explicit citations (CIS, provider well-architected controls)
- ATT&CK cloud techniques (already in v1) — **insufficient alone** for CSPM claim

## Required per row

- `evidence[].source_record_id` and `control_id` or `artifact_path`
- `cloud_provider` + `control_family`
- No invented “critical misconfig” without an artifact

## Split rule

Group by account/project/artifact id so the same cloud asset does not leak across train/test.
