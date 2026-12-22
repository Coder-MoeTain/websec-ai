"""Evidence roles for traffic bound to a finding.

Roles mirror the ARTEX convention but are independently defined:

* ``baseline``     -- a normal/control request (what safe behaviour looks like)
* ``proof``        -- the request/response that demonstrates the issue
* ``verification`` -- an additional confirming exchange
* ``supporting``   -- auxiliary evidence (the default)

A ``TrafficRef`` points at an already-captured, passively recorded exchange by
id. Binding never fetches or re-probes; an id must refer to evidence that
already exists in the operator's store.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

EVIDENCE_ROLES = ("baseline", "proof", "verification", "supporting")
_DEFAULT_ROLE = "supporting"


class EvidenceRoleError(ValueError):
    """Raised when a traffic reference is malformed."""


@dataclass(frozen=True)
class TrafficRef:
    traffic_id: str
    role: str = _DEFAULT_ROLE
    note: str = ""

    def __post_init__(self) -> None:
        if not str(self.traffic_id).strip():
            raise EvidenceRoleError("traffic_id must be a non-empty string")
        if self.role not in EVIDENCE_ROLES:
            raise EvidenceRoleError(
                f"unknown evidence role {self.role!r}; expected one of {EVIDENCE_ROLES}"
            )
        if len(str(self.note)) > 2000:
            raise EvidenceRoleError("note too long (max 2000 chars)")

    def to_dict(self) -> dict[str, Any]:
        return {"traffic_id": self.traffic_id, "role": self.role, "note": self.note}

    @classmethod
    def from_any(cls, value: Any) -> "TrafficRef":
        if isinstance(value, TrafficRef):
            return value
        if isinstance(value, str):
            return cls(traffic_id=value)
        if isinstance(value, dict):
            return cls(
                traffic_id=str(value.get("traffic_id") or value.get("id") or "").strip(),
                role=str(value.get("role") or _DEFAULT_ROLE).strip().lower(),
                note=str(value.get("note") or ""),
            )
        raise EvidenceRoleError(f"cannot interpret {type(value).__name__} as a TrafficRef")


def normalize_refs(refs: Iterable[Any]) -> list[TrafficRef]:
    """Coerce a mixed iterable into validated ``TrafficRef`` objects.

    Order is preserved and is the initial evidence order. A later duplicate of
    the same (traffic_id, role) is dropped; the first note wins.
    """
    out: list[TrafficRef] = []
    seen: set[tuple[str, str]] = set()
    for item in refs:
        ref = TrafficRef.from_any(item)
        key = (ref.traffic_id, ref.role)
        if key in seen:
            continue
        seen.add(key)
        out.append(ref)
    return out
