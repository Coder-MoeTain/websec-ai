"""Identity-diff v1 -- passive authorization-evidence comparison.

A clean-room, MIT-licensed adaptation of ARTEX's ``diff_identity`` tool
(`docs/identity-diff.md`). It compares two HTTP exchanges that were ALREADY
recorded during an authorized test under different sessions, to investigate
object- and function-level authorization (BOLA/BFLA) -- without fetching the
target again. No ARTEX source is copied.

Invariants (faithful to the tool, enforced here):

* **Passive.** Operates only on already-captured exchanges. There is no network
  code in this package.
* **Credential values are never returned.** Authorization / Cookie / X-API-Key
  headers are compared by salted hash only; the result says ``same`` /
  ``different`` / ``not_observed`` and never exposes a value.
* **Never auto-confirmed.** A positive authz signal is advisory only
  (``needs_human_confirmation``), consistent with WebSec-AI's rule that findings
  are confirmed by a human, never by the tool.
"""

from __future__ import annotations

from research.identity_diff_v1.diff import IdentityDiffResult, diff_identity
from research.identity_diff_v1.signal import AuthzSignal, classify

__all__ = ["IdentityDiffResult", "diff_identity", "AuthzSignal", "classify"]
