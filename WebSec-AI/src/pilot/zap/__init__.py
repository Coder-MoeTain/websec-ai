"""OWASP ZAP is not launched by this process.

Active scanning and a vulnerable practice target are outside this console.
The status stays not_run until an operator imports evidence they collected.
"""

from __future__ import annotations

from typing import Any


def zap_status() -> dict[str, Any]:
    return {
        "tool": "owasp_zap",
        "status": "not_run",
        "version": None,
        "passive_scan": "not_run",
        "active_scan": "not_run",
        "reason": "This application does not start OWASP ZAP or send scan traffic.",
    }
