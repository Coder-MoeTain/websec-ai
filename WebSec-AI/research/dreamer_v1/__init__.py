"""Dreamer v1 -- display-only memory consolidation. Decides nothing.

A clean-room, MIT-licensed adaptation of ARTEX's Dreamer concept
(`docs/dreamer-proposal.md`). It reflects over *closed* task records and emits
"fact candidates" for a display surface only. No ARTEX source is copied.

Hard invariants (faithful to the proposal, enforced here):

* **Separate store.** Candidates live in their own store, never in the task or
  evidence graph.
* **Never in planner context.** Candidates never enter planner/worker context,
  tools or triggers. `planner_context_contribution()` is hard-wired to return
  nothing, and there is no code path that injects a candidate into an agent
  prompt.
* **Off by default.** `WEBSEC_DREAMER` is `off` unless set to `on`.
* **Redacted + budgeted.** Excerpts are redacted (C3 redaction) and each run is
  capped; stale/cancelled candidates are discarded. Retried inputs keep their
  first source snapshot.
"""

from __future__ import annotations

from research.dreamer_v1.consolidate import consolidate, dreamer_enabled
from research.dreamer_v1.store import DreamerStore, FactCandidate, planner_context_contribution

__all__ = [
    "consolidate",
    "dreamer_enabled",
    "DreamerStore",
    "FactCandidate",
    "planner_context_contribution",
]
