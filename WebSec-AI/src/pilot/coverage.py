"""Endpoint states from scope checks and completed scan evidence.

Passing the allowlist does not mark an endpoint scanned.
"""

from __future__ import annotations

from typing import Any

EVIDENCE_STATES = {"queued", "scan_started", "scanned", "scan_failed"}


def assign_endpoint_states(
    partitioned: dict[str, list[dict[str, Any]]],
    scan_requests: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    evidence: dict[tuple[str, str], tuple[str, str | None]] = {}
    for request in scan_requests:
        if not isinstance(request, dict):
            continue
        key = _key(request.get("url"), request.get("method"))
        state = _evidence_state(request)
        if state == "not_tested" or evidence.get(key, (None, None))[0] == "scanned":
            continue
        ref = request.get("evidence_ref")
        evidence[key] = (state, ref.strip() if isinstance(ref, str) and ref.strip() else None)
    endpoints: list[dict[str, Any]] = []
    for item in partitioned.get("in_scope") or []:
        state, ref = evidence.get(_key(item.get("url"), item.get("method")), ("not_tested", None))
        endpoints.append({
            **item, "discovered": True, "state": state, "tested": state == "scanned",
            "request_evidence_ref": ref,
        })
    for item in partitioned.get("refused") or []:
        endpoints.append({**item, "discovered": True, "state": "excluded", "tested": False})
    return endpoints


def coverage_counts(endpoints: list[dict[str, Any]]) -> dict[str, int]:
    counts = {name: 0 for name in ("discovered", "in_scope", "queued", "scan_started", "scanned", "scan_failed", "excluded", "not_tested")}
    counts["discovered"] = len(endpoints)
    for endpoint in endpoints:
        state = endpoint.get("state")
        if state in counts:
            counts[state] += 1
        if state != "excluded":
            counts["in_scope"] += 1
    return counts


def _evidence_state(record: dict[str, Any]) -> str:
    state = str(record.get("state") or "")
    if state not in EVIDENCE_STATES:
        return "not_tested"
    ref = record.get("evidence_ref")
    if state == "scanned" and not (isinstance(ref, str) and ref.strip()):
        return "not_tested"
    return state


def _key(url: Any, method: Any) -> tuple[str, str]:
    return (str(url or ""), str(method or "").upper())
