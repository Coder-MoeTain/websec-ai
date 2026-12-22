"""RSI lessons mode gate. Default off; inject is an explicit owner action."""

from __future__ import annotations

import os

MODE_OFF = "off"
MODE_SHADOW = "shadow"
MODE_INJECT = "inject"
_VALID = (MODE_OFF, MODE_SHADOW, MODE_INJECT)

_ENV = "WEBSEC_RSI_LESSONS"


def rsi_lessons_mode() -> str:
    mode = os.environ.get(_ENV, "").strip().lower()
    return mode if mode in _VALID else MODE_OFF
