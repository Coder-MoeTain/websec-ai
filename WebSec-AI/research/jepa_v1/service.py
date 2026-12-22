"""Advisory scoring service around the world model. Fail-open, off by default.

The service turns a raw exchange dict into a secret-free descriptor, scores it,
and returns advisory numbers plus the mode it ran in. It never raises to the
caller: any internal error yields a neutral result so a broken scorer can never
block or pause an assessment. It decides nothing -- callers treat the output as
a hint only.
"""

from __future__ import annotations

import os
from typing import Any

from research.jepa_v1.features import exchange_to_features, is_secret_free
from research.jepa_v1.model import WorldModel, neutral_score

_MODE_VAR = "WEBSEC_JEPA_MODE"
_VALID_MODES = ("off", "shadow", "active")


def jepa_mode() -> str:
    mode = os.environ.get(_MODE_VAR, "off").strip().lower()
    return mode if mode in _VALID_MODES else "off"


class JepaService:
    def __init__(self, model: WorldModel | None = None) -> None:
        self._model = model if model is not None else WorldModel()

    def score_exchange(self, exchange: dict[str, Any]) -> dict[str, Any]:
        mode = jepa_mode()
        if mode == "off":
            out = neutral_score("mode_off")
            out["mode"] = "off"
            out["advisory"] = True
            return out
        try:
            descriptor = exchange_to_features(exchange)
            if not is_secret_free(descriptor):
                out = neutral_score("rejected_not_secret_free")
                out["mode"] = mode
                out["advisory"] = True
                return out
            scored = self._model.score(descriptor.to_vector())
        except Exception as exc:  # noqa: BLE001 - fail-open by design
            out = neutral_score("error_failed_open")
            out["mode"] = mode
            out["advisory"] = True
            out["error"] = type(exc).__name__
            return out
        scored["mode"] = mode
        scored["advisory"] = True
        # Advisory only: never a decision, never stored as a fact.
        scored["decision"] = None
        return scored
