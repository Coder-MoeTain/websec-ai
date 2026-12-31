"""Hardening layer v1: stronger authorization and prompt-injection defense.

Clean-room Python reimplementation of safety concepts (argv-prefix command
gating, dial-time target pinning, nonce-tagged untrusted-output framing)
inspired by the ARTEX project (AGPL-3.0). No ARTEX source code is copied; the
mechanisms here are independently written for WebSec-AI and are MIT-licensed
as part of this repository.

Scope note: this layer only *adds* refusals and framing. It never widens the
designated-lab scope, never trusts a model-asserted authorization, and never
enables an active or exploit tool. It strengthens the passive, lab-only stance
documented in ``research/lab_scope.py`` and ``research/agent/lab_authz.py``.
"""

from __future__ import annotations

from research.hardening_v1.argv_gate import (
    ArgvDecision,
    evaluate_command,
    simple_commands,
)
from research.hardening_v1.intent_gate import IntentScreen, screen_objective, screen_query
from research.hardening_v1.target_gate import TargetPin, check_redirect, pin_and_check
from research.hardening_v1.untrusted_boundary import (
    make_nonce,
    untrusted_boundary_enabled,
    wrap_untrusted,
)

__all__ = [
    "ArgvDecision",
    "evaluate_command",
    "simple_commands",
    "IntentScreen",
    "screen_objective",
    "screen_query",
    "TargetPin",
    "check_redirect",
    "pin_and_check",
    "make_nonce",
    "untrusted_boundary_enabled",
    "wrap_untrusted",
]
