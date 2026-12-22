# ARTEX strengths integrated into WebSec-AI (v1)

This note records the ARTEX-inspired hardening added to WebSec-AI, why each item
was chosen, and how to use it.

## Provenance and license

ARTEX (`github.com/BaaRai/ARTEX`) is **AGPL-3.0**; WebSec-AI is **MIT**. None of
ARTEX's source was copied. Every module below is an independent, clean-room
Python implementation of a *concept*, written for WebSec-AI and MIT-licensed.
ARTEX is credited as inspiration in each module's docstring.

## Scope boundary and the v1.1 extension

WebSec-AI began as defensive, passive, and lab-only (designated lab
`http://127.0.0.1:3000`, findings never auto-confirmed, no fabrication). C1–C4
adapted ARTEX's **safety, evidence, authorization, audit and ops-politeness**
strengths within that stance.

**v1.1** then adapted the remaining ARTEX strengths under a strict lab-only,
fail-closed contract (C5–C8 below): a gated offensive-tool harness, the JEPA
world-model scorer, a containment/egress policy layer, and a read-only console
surface. Two clarifications held throughout:

- *"Go"* is a language, not a feature; ARTEX's Go components' concepts live in
  the Python modules here, so nothing was ported "as Go".
- The offensive harness **changes WebSec-AI's thesis posture** — it is no longer
  purely passive. It is disabled by default and can only ever act against the
  local lab; see C5 and the posture note at the end.

What remains deliberately *not* done: no unrestricted/external-target offensive
capability, no exploit payloads authored in-repo, and no weakening of the C1
default deny-lists or the `research/lab_scope` always-denied tools.

## What was added

### C1 — Authorization + prompt-injection defense  (`research/hardening_v1/`)
- `argv_gate.py` — argv-prefix allow/deny/ask grammar. An allow matches only a
  single plain simple command; it never inherits through a pipeline,
  redirection, wrapper (`sudo`/`env`/`timeout`/`xargs`/`sh -c`), substitution or
  expansion. Deny/ask inspect every simple command in the line.
- `target_gate.py` — dial-time target pinning; a redirect that leaves the pinned
  lab host/port is refused (not followed).
- `untrusted_boundary.py` — nonce-tagged framing of tool output so injected
  instructions in tool results cannot be confused with operator instructions.
- `intent_gate.py` — paraphrase-resistant screen (offensive *action + object*)
  that closes the natural-language bypass the PhD notes flagged in the legacy
  keyword regex. Wired additively into `research/agent/loop.py`
  (`refuse_if_unauthorized`): it only *adds* refusals; benign questions are
  unaffected.

### C2 — Evidence binding + coverage  (`research/evidence_binding_v1/`)
- `traffic_roles.py` — evidence roles `baseline / proof / verification /
  supporting`; references point at already-captured passive traffic by id.
- `binding_store.py` — per-finding ordered refs with a monotonic
  `evidence_version`; stale-version writes are rejected (optimistic
  concurrency), so a report stays pinned to the evidence it was written against.
  Re-appending the same snapshot is idempotent.
- `coverage_ledger.py` — asset test-coverage ledger: which tool/intent touched
  which asset, and which assets are untested.

### C3 — Console hardening  (`research/console_hardening_v1/`)
- `secret_vault.py` — AES-256-GCM sealing bound to `table.column` (AAD). Needs
  the `cryptography` package; when absent it raises `EncryptionUnavailable`
  rather than pretending to encrypt. **Not active on the research server yet**
  (no `cryptography`, no outbound network for pip). Install `cryptography`
  (pinned) to enable, then set `WEBSEC_SECRET_KEY` to a base64 256-bit key.
- `integrity.py` — HMAC-SHA256 tamper tags bound to `table.column`
  (dependency-free; integrity, not confidentiality).
- `redaction.py` — masks bearer/authorization, API keys, cookies, JWTs, AWS
  keys and private-key blocks before text reaches a log or export.

### C4 — Ops safety  (`research/ops_safety_v1/`)
- `egress_governor.py` — per-host token bucket + concurrency cap + 429/503
  backoff to keep authorized lab traffic polite (injectable clock, deterministic).
- `side_question.py` — human-in-the-loop board: suspend an intent until an
  operator answers a question.
- `../documentation/RSI_SAFETY_CONTRACT.md` — guardrails any future
  self-improvement work must meet (immutable surfaces, benchmark-gated adoption,
  one-step rollback). Contract only; nothing self-modifies.

### C5 — Gated offensive lab harness  (`research/offensive_lab_v1/`)
Orchestrates operator-installed external tools (sqlmap, nuclei, ffuf, nikto,
dalfox, katana) **only** against the designated lab. Fail-closed invariants:
- `authorization.py` — runs nothing unless `WEBSEC_OFFENSIVE_LAB` is truthy
  *and* a confirmed `LabAuthorization` is supplied; the authorization is itself
  scope-checked to the lab.
- `harness.py` — every request is pinned to 127.0.0.1:3000 (C1 `target_gate`);
  `plan()` builds argv and is DRY_RUN by default; `execute()` runs only with
  explicit `allow_execute`, an installed binary, and a valid plan. No exploit
  payloads are authored here. Every decision is audited.
- `tool_spec.py` — invocation shapes only (no payloads). The C1 argv deny-list
  and `lab_scope.ALWAYS_DENIED_TOOLS` remain the default and are not weakened;
  this is a separate opt-in path.

### C6 — JEPA world-model sidecar  (`research/jepa_v1/`)
An advisory scorer that decides nothing. `features.py` reduces an exchange to a
16-d **secret-free** vector (enums, bucketed sizes, salted path-template hash —
no URLs/headers/tokens/bodies). `model.py` is a tiny PyTorch predictor
(surprise / uncertainty / p(no-change) / p(refused)); untrained or torch-absent
→ neutral zeros. `service.py` is **off by default** (`WEBSEC_JEPA_MODE`),
fail-open, and never returns a decision. Checkpoints load with
`weights_only=True`.

### C7 — Containment / egress policy  (`research/containment_v1/`)
A runtime-agnostic policy layer: `network_policy.py` is an egress allowlist that
defaults to the lab only and denies everything else (fail-closed);
`sandbox_profile.py` renders a locked-down docker-compose fragment (read-only
rootfs, `no-new-privileges`, `cap_drop: ALL`, internal network) and a policy
dict; `enforcement.py` guards in-process egress (`assert_egress_allowed`). It
strengthens, never widens, the lab containment.

### C8 — Console surface  (`src/web/hardening_api.py`, `src/web/static/hardening_panel.html`)
A **read-only** FastAPI router (guarded by the `read` capability) exposing
status, offensive-gate state, containment policy, an egress checker, JEPA status
and coverage summary; plus a dependency-free static panel that renders them.
`app.py` is **not** modified — mount explicitly via `include_hardening_routes`.

## v1.2 — remaining on-thesis strengths (C9–C11)

A second audit of ARTEX found three further strengths that fit WebSec-AI's
defensive/passive/default-off stance (unlike C5). All are clean-room and MIT.

### C9 — Dreamer, display-only memory consolidation  (`research/dreamer_v1/`)
Reflects over *closed* task records and emits redacted "fact candidates" to a
**separate display store** only (`docs/dreamer-proposal.md`). Off by default
(`WEBSEC_DREAMER`); excerpts redacted via C3; per-run budget; idempotent
(retries keep the first snapshot). `planner_context_contribution()` is
hard-wired to return nothing — candidates can never enter planner context,
tools or triggers. It decides nothing.

### C10 — identity-diff, passive authz evidence  (`research/identity_diff_v1/`)
`diff_identity(baseline, comparison)` compares two **already-recorded**
exchanges from an authorized test (`docs/identity-diff.md`) to investigate
BOLA/BFLA. No network code in the package. Credential headers
(Authorization/Cookie/X-API-Key) are compared by salted HMAC only —
`same`/`different`/`not_observed`, values never returned. Response equality
ignores JSON whitespace/key order and preserves large-integer precision.
`classify()` emits only an advisory signal (`needs_human_confirmation`); never
auto-confirmed.

### C11 — RSI lessons ledger, shadow mode  (`research/rsi_lessons_v1/`)
The memory arm of the RSI contract (loop B). An append-only, **evidence-gated**
ledger: a lesson is admitted only with a cue, an action, and ≥1 evidence row
(`docs/rsi-lessons.md`; admission rule after the openly-published harness2
Library idea, Google Research, Apache-2.0). Modes via `WEBSEC_RSI_LESSONS`:
`off` (default, nothing happens), `shadow` (select + log, **inject nothing** —
prompt unchanged), `inject` (append a code-owned block *after* the rendered
prompt). Enabling `inject` is an explicit owner action per the contract.

## Tests and status

New tests: C1–C4 `tests/test_hardening_v1_*.py`,
`tests/test_evidence_binding_v1.py`, `tests/test_coverage_ledger_v1.py`,
`tests/test_console_hardening_v1.py`, `tests/test_ops_safety_v1.py`; C5–C8
`tests/test_offensive_lab_v1.py`, `tests/test_jepa_v1.py`,
`tests/test_containment_v1.py`, `tests/test_hardening_api_v1.py`; C9–C11
`tests/test_dreamer_v1.py`, `tests/test_identity_diff_v1.py`,
`tests/test_rsi_lessons_v1.py` (~145 tests in all). The 29 failures in a full
run are pre-existing (identical to the pre-change baseline) and unrelated to
this work; extra skips are the AES vault test when `cryptography` is absent and
the JEPA model test when PyTorch is absent.

## Thesis posture note

C1–C4, C6–C11 preserve the defensive/passive/lab-only stance (C9–C11 are all
default-off and advisory/passive). C5 does not: it
adds a real (though lab-pinned, opt-in, fail-closed) offensive capability. Any
publication or claim that describes WebSec-AI as "non-offensive" must either
keep C5 disabled and uninstalled, or be revised to describe the gated lab-only
offensive mode honestly. This is an owner decision, recorded here so it is made
deliberately.

Run the suite on the research server with:

```
set PYTHONPATH=<repo>\.venv\Lib\site-packages
"C:\Program Files\Python312\python.exe" -S -m pytest tests -q -o addopts=
```
(`-S` avoids a stray system `tests` package shadowing the repo's.)
