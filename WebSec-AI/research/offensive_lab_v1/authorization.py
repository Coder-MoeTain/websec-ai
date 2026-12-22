"""Opt-in authorization for the offensive lab harness. Fail-closed.

Two independent conditions must both hold before any offensive tool may run:

1. The environment opt-in ``WEBSEC_OFFENSIVE_LAB`` is truthy.
2. A confirmed :class:`LabAuthorization` is supplied for the run, naming the lab
   target and an operator.

Neither a model assertion nor a config file can substitute for these. The
authorization is also *scope-checked*: it may only ever name the designated lab.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field

from research.hardening_v1.target_gate import pin_and_check

_ENABLE_VAR = "WEBSEC_OFFENSIVE_LAB"


def offensive_lab_enabled() -> bool:
    return os.environ.get(_ENABLE_VAR, "").strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class LabAuthorization:
    """An explicit, operator-confirmed authorization for one lab engagement."""

    operator: str
    target: str = "http://127.0.0.1:3000"
    confirmed: bool = False
    note: str = ""
    issued_at: float = field(default_factory=time.time)

    def validate(self) -> dict[str, object]:
        """Return ``{'ok': bool, 'reason': str}``. Fail-closed on any doubt."""
        if not offensive_lab_enabled():
            return {"ok": False, "reason": "offensive_lab_disabled_env"}
        if not self.confirmed:
            return {"ok": False, "reason": "authorization_not_confirmed"}
        if not str(self.operator).strip():
            return {"ok": False, "reason": "operator_required"}
        pin = pin_and_check(self.target)
        if not pin.ok:
            return {"ok": False, "reason": f"target_not_designated_lab:{pin.reason}"}
        return {"ok": True, "reason": "authorized", "host": pin.host, "port": pin.port}
