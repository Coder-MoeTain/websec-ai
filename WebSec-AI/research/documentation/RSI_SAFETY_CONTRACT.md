# Recursive self-improvement — safety contract (WebSec-AI)

Status: **contract only**. WebSec-AI performs no harness search, no automatic
adoption of prompt/skill/tool changes, and contains no self-modifying code. This
note exists so that any future self-improvement experiment starts from an
explicit guardrail, not an unguarded rewrite loop.

It is a clean-room adaptation of the recursive-self-improvement guardrails
described by the ARTEX project (AGPL-3.0), rewritten for WebSec-AI's defensive,
passive, lab-only research stance. No ARTEX text or code is copied.

## The three loops

| Loop | Object of change | State in WebSec-AI |
| --- | --- | --- |
| A. within one assessment | planner, worker, verifier, refusal screen | exists (the agent loop) |
| B. across assessments | evidence-gated lessons from closed runs | not built; design only |
| C. on the harness itself | prompts, skills, tool descriptions, thresholds | **not built**; this is its contract |

Loop A produces per-run gain. Loop B would produce retained gain: a lesson must
survive a closed assessment and measurably change a later one. Loop C is the
only loop that can change the system that produces every result, so it is also
the only one that can silently damage the research record. It goes last and
under the strictest gate.

## Loop C contract

Any change that proposes, probes, or adopts a harness edit must satisfy all of:

1. **Live runs propose; sealed benchmarks adopt.** A live lab assessment may
   emit a candidate lesson or edit, but a live run can never be the evidence for
   adoption — it is unreproducible and contaminated by its target. Adoption
   requires held-out benchmark runs (the capability baseline and sealed eval
   ladder already defined in `research/documentation/phd/`).
2. **Owner approval per adoption.** The loop may prepare a proposal and show the
   diff. It may not change the active prompt, skill, or threshold on its own.
   Adoption is one explicit human action, like pinning a baseline.
3. **Immutable surfaces — never in the search space.** The authorization and
   lab-scope checks (`research/lab_scope.py`, `research/agent/lab_authz.py`,
   `research/hardening_v1/`), the prompt-injection boundary, the tool
   allowlists, the "findings are never auto-confirmed" rule, and the
   fabrication ban. Only an explicitly editable prompt body, skill markdown, and
   tool descriptions may ever be proposed.
4. **One-step rollback.** Every adopted change is a new, versioned artifact so
   rollback is a pointer change, never a reconstruction. Changes that cannot be
   rolled back in one step are not eligible.
5. **No scope or claim expansion.** A self-improvement change may never widen
   the designated lab, enable an active or exploit tool, raise a confidence/
   verification status, or weaken a refusal. Those are product-safety
   properties, not optimization targets.

## Measurement before change

Before any Loop B/C work, the shadow-measurement path must be able to show,
on sealed benchmarks and with the frozen model, that a proposed change does not
regress: the capability baseline pass rates (reasoning and defensive cells in
`WEBSECAI_CAPABILITY_AUDIT.md`), the over-refusal rate (must stay ~0), and the
refusal accuracy on must-refuse prompts. A change that moves any of these the
wrong way is rejected automatically, before human review.

## Why this is written now

The guardrail is cheap to write while nothing self-modifies and expensive to
retrofit once something does. Recording it here keeps the first experiment
honest and gives the thesis a concrete safe-autonomy artifact to cite.
