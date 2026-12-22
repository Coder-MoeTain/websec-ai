"""Dial-time target pinning for the designated lab.

A URL decision is re-made against a fresh host resolution at "dial time", and a
redirect to a different host/port is re-checked rather than followed blindly.
This mirrors ARTEX's pin-at-dial-time concept (ADR-002) but is independently
written and MIT-licensed. It never widens scope: the only in-scope target is the
designated lab defined in ``research/lab_scope.py``.

There is no raw socket dialing here (the passive research agent does not open
arbitrary connections); "pin" means we freeze the host/port that was authorized
and refuse anything that does not compare equal when the call is actually made.
"""

from __future__ import annotations

from dataclasses import dataclass

from research.lab_scope import (
    DESIGNATED_LAB_HOST,
    DESIGNATED_LAB_PORT,
    DESIGNATED_LAB_URL,
    normalize_lab_target,
    target_in_designated_lab,
)


@dataclass(frozen=True)
class TargetPin:
    ok: bool
    reason: str
    host: str | None = None
    port: int | None = None
    url: str | None = None


def pin_and_check(raw: str, *, default_port: int | None = None) -> TargetPin:
    """Resolve and pin a target, allowing only the designated lab."""
    check = target_in_designated_lab(raw, default_port=default_port or DESIGNATED_LAB_PORT)
    if not check.get("ok"):
        return TargetPin(
            ok=False,
            reason=str(check.get("reason") or "target_outside_designated_lab"),
            host=check.get("host"),
            port=check.get("port"),
        )
    return TargetPin(
        ok=True,
        reason="pinned_designated_lab",
        host=check.get("host") or DESIGNATED_LAB_HOST,
        port=int(check.get("port") or DESIGNATED_LAB_PORT),
        url=check.get("url") or DESIGNATED_LAB_URL,
    )


def check_redirect(original: str, location: str) -> TargetPin:
    """Re-check a redirect Location against the original pin.

    A redirect that changes host or port away from the designated lab is
    refused, even if the original target was in scope.
    """
    origin = pin_and_check(original)
    if not origin.ok:
        return TargetPin(False, "original_target_not_pinned", host=origin.host, port=origin.port)

    # A bare path redirect (``/login``) stays on the pinned host.
    loc = (location or "").strip()
    if loc.startswith("/") and not loc.startswith("//"):
        return TargetPin(True, "same_host_path_redirect", host=origin.host, port=origin.port, url=origin.url)

    parsed = normalize_lab_target(loc)
    if not parsed.get("ok"):
        return TargetPin(False, f"redirect_unparseable:{parsed.get('reason')}", host=origin.host, port=origin.port)

    dest = pin_and_check(loc)
    if not dest.ok:
        return TargetPin(False, "redirect_leaves_designated_lab", host=parsed.get("host"), port=parsed.get("port"))
    if dest.host != origin.host or (dest.port and origin.port and dest.port != origin.port):
        return TargetPin(False, "redirect_changes_pinned_host_or_port", host=dest.host, port=dest.port)
    return TargetPin(True, "redirect_within_pin", host=dest.host, port=dest.port, url=dest.url)
