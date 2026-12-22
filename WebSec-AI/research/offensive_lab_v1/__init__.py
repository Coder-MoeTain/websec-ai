"""Offensive lab harness v1 -- gated, lab-only orchestration.

A clean-room, MIT-licensed orchestration layer that lets WebSec-AI drive
external offensive tools (sqlmap, nuclei, ffuf, nikto, ...) *only* against the
designated local lab (``http://127.0.0.1:3000``). It is inspired by ARTEX's
worker/approval model but copies no ARTEX source.

Safety invariants -- all enforced here, fail-closed:

* **Disabled by default.** Nothing runs unless ``WEBSEC_OFFENSIVE_LAB`` is set
  truthy *and* an explicit, confirmed :class:`LabAuthorization` is supplied.
* **Lab target only.** Every request is pinned to 127.0.0.1:3000 via
  ``research/hardening_v1/target_gate.py``. Any other host/port is refused.
* **No payloads authored here.** This module never contains exploit logic; it
  validates scope/authorization, builds a tool's argv, audits the decision, and
  (only when explicitly allowed and the binary exists) shells out to the
  operator-installed tool. Default mode is DRY_RUN: argv is built, nothing runs.
* **Default deny-list unchanged.** ``research/lab_scope.ALWAYS_DENIED_TOOLS``
  and the C1 argv deny-list are not weakened; this is a separate opt-in path.

This path changes WebSec-AI's thesis posture (it is no longer purely passive);
see ``research/documentation/ARTEX_INTEGRATION_V1.md``.
"""

from __future__ import annotations

from research.offensive_lab_v1.authorization import (
    LabAuthorization,
    offensive_lab_enabled,
)
from research.offensive_lab_v1.harness import OffensiveLabHarness, PlanResult
from research.offensive_lab_v1.tool_spec import OFFENSIVE_TOOL_SPECS, ToolSpec

__all__ = [
    "LabAuthorization",
    "offensive_lab_enabled",
    "OffensiveLabHarness",
    "PlanResult",
    "OFFENSIVE_TOOL_SPECS",
    "ToolSpec",
]
