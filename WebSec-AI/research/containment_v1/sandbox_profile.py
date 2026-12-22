"""Sandbox profile: a declarative hardening spec + renderers.

The profile is runtime-agnostic. ``render_policy()`` emits a plain dict an
operator can map onto any sandbox; ``render_compose_fragment()`` emits a
docker-compose service fragment (read-only rootfs, dropped capabilities,
no-new-privileges, and an internal network) for the common Docker case.

Nothing here starts a container; it only describes one. The network section is
driven by a :class:`NetworkPolicy`, so the sandbox can never be rendered with a
wider egress allowance than the policy permits.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from research.containment_v1.network_policy import NetworkPolicy, lab_only_policy


@dataclass(frozen=True)
class SandboxProfile:
    name: str = "websec-lab-task"
    image: str = "websec/lab-task:pinned"
    read_only_rootfs: bool = True
    no_new_privileges: bool = True
    drop_capabilities: tuple[str, ...] = ("ALL",)
    add_capabilities: tuple[str, ...] = ()
    writable_paths: tuple[str, ...] = ("/tmp",)
    network: NetworkPolicy = field(default_factory=lab_only_policy)
    memory_limit: str = "1g"
    pids_limit: int = 256

    def render_policy(self) -> dict[str, object]:
        return {
            "name": self.name,
            "read_only_rootfs": self.read_only_rootfs,
            "no_new_privileges": self.no_new_privileges,
            "drop_capabilities": list(self.drop_capabilities),
            "add_capabilities": list(self.add_capabilities),
            "writable_paths": list(self.writable_paths),
            "egress_allowlist": self.network.allowlist(),
            "deny_all_other_egress": True,
            "memory_limit": self.memory_limit,
            "pids_limit": self.pids_limit,
        }

    def render_compose_fragment(self) -> dict[str, object]:
        extra_hosts = []
        allow = self.network.allowlist()
        # Pin each allowed host; the network itself is internal (no default route
        # off-host), so only the pinned lab endpoint is reachable.
        for entry in allow:
            extra_hosts.append(f"{entry['host']}:{entry['host']}")
        service = {
            "image": self.image,
            "read_only": self.read_only_rootfs,
            "security_opt": ["no-new-privileges:true"] if self.no_new_privileges else [],
            "cap_drop": list(self.drop_capabilities),
            "cap_add": list(self.add_capabilities),
            "tmpfs": list(self.writable_paths),
            "mem_limit": self.memory_limit,
            "pids_limit": self.pids_limit,
            "networks": ["lab_internal"],
        }
        return {
            "services": {self.name: service},
            "networks": {"lab_internal": {"internal": True}},
            "_egress_allowlist": allow,
        }


def lab_sandbox_profile() -> SandboxProfile:
    return SandboxProfile(network=lab_only_policy())
