# Staging pilot — WebSec-AI workspace

## Executive summary

In-scope endpoints recorded: 0. Targets refused: 0. Published confirmed findings: 0. Adjudicated model metrics were not computed.

WebSec-AI remains an experimental decision-support tool. This run is shadow mode: it does not block traffic or apply remediation.

## Application and test scope

- Owner: local-operator
- Window: 2026-12-10 to 2026-12-11
- Hosts: 127.0.0.1; 127.0.0.1
- Methods: GET
- Paths: /
- Excluded paths: none recorded
- Excluded services: none recorded
- Intensity: passive; budget 1 requests
- Stop procedure: Stop the local process.

## Phases

- Phase 1 application_discovery: recorded. In-scope and refused URLs from the supplied list.
- Phase 2 passive_dast: not_run. Passive DAST evidence is imported. This phase does not start a scanner.
- Phase 3 active_dast: not_run. Active DAST evidence is imported only after approval, at low intensity, inside the request budget.
- Phase 4 static_analysis_and_ai: recorded. Static findings are imported. Source snippets are scored only when a predictor is supplied.
- Phase 5 correlation: recorded. DAST, static analysis, and model confidence stay separate.
- Phase 6 manual_validation: not_run. No manual reviews were supplied.
- Phase 7 evaluation: not_run. Adjudicated labels were not supplied, so model metrics were not computed.

## Methodology and tools

- Imported DAST evidence is filtered to the approved host, method, and path allowlist.
- Static-analysis records keep their own rule, CWE, severity, and confidence.
- WebSec-AI scores source snippets only and records the checkpoint hash and threshold.
- A model probability does not confirm a vulnerability.

## Endpoint inventory

- In scope: 0
- Refused as out of scope: 0

## Confirmed vulnerabilities

None.

## Suspected vulnerabilities

None.

## False positives

None.

## AI prediction statistics

Adjudicated labels and scored source snippets are both required.

## DAST and static-analysis comparison

- Confirmed by both DAST and static analysis: 0
- Confirmed by DAST only: 0
- Confirmed by static analysis only: 0
- Confirmed source findings the model also marked vulnerable: 0
- AI-only findings published as confirmed: 0

## Manual validation evidence

- Reviews recorded: 0
- Review errors: 0

## Coverage

| Area | Status | Approach |
|---|---|---|
| authentication | not_tested | Test-account login and session checks |
| authorization_idor | not_tested | Compare permitted and unauthorized test-account access |
| sql_injection | not_tested | Controlled scanner checks and source-code review |
| xss | not_tested | Non-destructive reflection checks |
| ssrf | not_tested | Controlled lab-only validation with restricted egress |
| file_upload | not_tested | Test files in isolated staging storage |
| path_traversal | not_tested | Safe test fixtures and source review |
| security_misconfiguration | not_tested | Passive DAST and configuration review |
| sensitive_disclosure | not_tested | Response and error analysis |
| business_logic | not_tested | Manual workflow testing with synthetic data |

## Remediation recommendations

Remediation belongs to the application owner after a confirmed finding. This pilot does not change application code or configuration.

## Limitations and excluded test cases

- Categories marked not_tested were not claimed as assessed.
- Destructive operations, production integrations, and out-of-scope links were refused.
- The classifier does not assign CWE identifiers and does not score URLs or DAST reports.
- The classification threshold was not adjusted on these findings.
- Scanner versions belong in the imported evidence records; this report does not invent them.

## Acceptance checks

- authorized_scope: pass. Refused targets stayed out of the result sets.
- no_destructive_operations: pass. Destructive or unapproved active evidence was not accepted.
- critical_findings_reviewed: pass. Critical static findings have a manual review or none were imported.
- confirmed_findings_have_evidence: pass. Every published confirmation cites reviewer evidence.
- ai_metrics_use_adjudication: pass. The threshold was not fit on pilot findings.
- languages_reported_separately: pass. Language breakdown is present when adjudicated scores exist.
- model_identity_recorded: pass. Scored predictions retain the checkpoint hash.
- no_ai_only_confirmation: pass. No AI-only finding was published as confirmed.

Release decision: experimental
