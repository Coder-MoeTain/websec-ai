"""Containment v1 -- per-task network isolation + sandbox profile (policy layer).

A clean-room, MIT-licensed adaptation of ARTEX's per-task sandbox/network
isolation concept. WebSec-AI does not ship a container runtime here, so this is
the *policy* layer: a declarative egress allowlist and sandbox profile that

* default to the designated lab only (``127.0.0.1:3000``), deny everything else,
  fail-closed;
* render a docker-compose network fragment and a runtime policy dict an operator
  can apply to whatever sandbox they run; and
* provide a runtime guard (`assert_egress_allowed`) usable even without
  containers, so the same allowlist governs in-process egress decisions.

It strengthens, and never widens, the lab containment the thesis already
claims (`research/documentation/.../LAB_CONTAINMENT.md`).
"""

from __future__ import annotations

from research.containment_v1.enforcement import (
    EgressViolation,
    assert_egress_allowed,
    check_egress,
)
from research.containment_v1.network_policy import NetworkPolicy, lab_only_policy
from research.containment_v1.sandbox_profile import SandboxProfile, lab_sandbox_profile

__all__ = [
    "NetworkPolicy",
    "lab_only_policy",
    "SandboxProfile",
    "lab_sandbox_profile",
    "EgressViolation",
    "assert_egress_allowed",
    "check_egress",
]
