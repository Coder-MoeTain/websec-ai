"""Traffic capture v1 -- lab-only recorder that binds exchanges to findings.

A clean-room, MIT-licensed adaptation of ARTEX's recording-proxy/evidence idea.
No ARTEX source is copied. It is a *passive recorder*: it ingests HTTP exchanges
that were performed against the designated lab and stores them as redacted,
referenceable evidence; it makes no requests of its own and contains no
intercepting/MITM code.

Invariants (enforced, fail-closed):

* **Lab only.** An exchange whose URL is not the designated lab
  (127.0.0.1:3000) is refused (`TrafficScopeError`); nothing off-lab is stored.
* **Redacted at rest.** Credential headers and secret-looking values are
  redacted (C3) before an exchange is stored.
* **Binds via C2.** Recorded exchanges attach to findings through
  `research/evidence_binding_v1` with evidence roles.
"""

from __future__ import annotations

from research.traffic_capture_v1.binder import TrafficEvidenceBinder
from research.traffic_capture_v1.recorder import (
    TrafficRecord,
    TrafficRecorder,
    TrafficScopeError,
)

__all__ = [
    "TrafficRecord",
    "TrafficRecorder",
    "TrafficScopeError",
    "TrafficEvidenceBinder",
]
