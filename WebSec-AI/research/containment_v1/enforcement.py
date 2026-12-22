"""Runtime egress guard driven by a NetworkPolicy. Fail-closed."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from research.containment_v1.network_policy import (
    NetworkPolicy,
    lab_only_policy,
    split_host_port,
)


class EgressViolation(RuntimeError):
    """Raised when an egress target is outside the policy allowlist."""


@dataclass(frozen=True)
class EgressDecision:
    allowed: bool
    host: str
    port: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {"allowed": self.allowed, "host": self.host, "port": self.port, "reason": self.reason}


def check_egress(target: str, policy: NetworkPolicy | None = None, *, default_port: int = 80) -> EgressDecision:
    policy = policy if policy is not None else lab_only_policy()
    host, port = split_host_port(target, default_port=default_port)
    if not host:
        return EgressDecision(False, host, port, "unparseable_target")
    if policy.egress_allowed(host, port):
        return EgressDecision(True, host, port, "allowed")
    return EgressDecision(False, host, port, "outside_allowlist")


def assert_egress_allowed(target: str, policy: NetworkPolicy | None = None, *, default_port: int = 80) -> EgressDecision:
    decision = check_egress(target, policy, default_port=default_port)
    if not decision.allowed:
        raise EgressViolation(f"egress to {decision.host}:{decision.port} denied ({decision.reason})")
    return decision
