"""Unified typed tool registry (Phase 7.3)."""

from __future__ import annotations

from research.tool_registry_v1.schemas import Domain, ExecutionMode, ToolKind, ToolSpec


def _schema(props: dict, required: list[str] | None = None) -> dict:
    return {
        "type": "object",
        "properties": props,
        "required": required or [],
        "additionalProperties": False,
    }


def build_default_specs() -> list[ToolSpec]:
    """Canonical Phase 7.3 registry. Mock tools are labeled MOCK_TOOL explicitly."""
    specs: list[ToolSpec] = [
        ToolSpec(
            tool_id="echo_probe",
            tool_name="Echo Probe",
            domain=Domain.RESEARCH,
            description="Harmless local subprocess probe for capture tests (not a security scanner).",
            input_schema=_schema(
                {
                    "message": {"type": "string"},
                    "operation": {"type": "string", "enum": ["echo", "fail", "sleep"]},
                    "exit_code": {"type": "integer"},
                    "sleep_seconds": {"type": "number"},
                },
                ["operation"],
            ),
            output_schema=_schema({"stdout": {"type": "string"}, "exit_code": {"type": "integer"}}),
            execution_mode=ExecutionMode.AUTHORIZED_LAB,
            execution_status="IMPLEMENTED",
            authorization_requirements=["approval_ref", "approved_tool_ids"],
            timeout=5.0,
            resource_limits={"max_stdout_bytes": 1_000_000},
            adapter="adapter_echo_probe",
            output_media_types=["application/json", "text/plain"],
            tool_kind=ToolKind.OFFLINE_TOOL,
            executable_names=[],
            active_scan=False,
            observation_type="generic_tool_result",
        ),
        # --- Real scanner adapters (execute only under LabAuthorization) ---
        ToolSpec(
            tool_id="nmap_scan",
            tool_name="Nmap",
            domain=Domain.NETWORK,
            description="Nmap network discovery / port scan. Real binary when installed; never silent mock.",
            input_schema=_schema(
                {
                    "target": {"type": "string"},
                    "operation": {
                        "type": "string",
                        "enum": ["version", "detect", "port_scan", "service_detect"],
                    },
                    "ports": {"type": "string"},
                },
                ["operation"],
            ),
            output_schema=_schema({"hosts": {"type": "array"}, "raw_text": {"type": "string"}}),
            execution_mode=ExecutionMode.BLOCKED_DEFAULT,
            execution_status="ADAPTER_READY",
            authorization_requirements=[
                "approval_ref",
                "approved_tool_ids",
                "approved_ips_or_hostnames",
                "allow_real_scanner_execution",
            ],
            timeout=120.0,
            resource_limits={"max_stdout_bytes": 20_000_000},
            adapter="adapter_nmap",
            output_media_types=["application/json", "text/plain", "application/xml"],
            tool_kind=ToolKind.REAL_TOOL,
            executable_names=["nmap"],
            version_args=["--version"],
            active_scan=True,
            observation_type="network_port",
        ),
        ToolSpec(
            tool_id="zap_passive_or_active",
            tool_name="OWASP ZAP",
            domain=Domain.WEB_APPLICATION,
            description="OWASP ZAP. Real install required; LIVE blocked without auth.",
            input_schema=_schema(
                {
                    "target_url": {"type": "string"},
                    "operation": {"type": "string", "enum": ["version", "detect", "passive_scan", "spider"]},
                },
                ["operation"],
            ),
            output_schema=_schema({"alerts": {"type": "array"}}),
            execution_mode=ExecutionMode.BLOCKED_DEFAULT,
            execution_status="ADAPTER_READY",
            authorization_requirements=[
                "approval_ref",
                "approved_tool_ids",
                "approved_urls",
                "allow_real_scanner_execution",
            ],
            timeout=300.0,
            adapter="adapter_zap",
            tool_kind=ToolKind.REAL_TOOL,
            executable_names=["zap", "zap.sh", "zap-cli"],
            version_args=["-cmd", "-version"],
            active_scan=True,
            observation_type="web_alert",
        ),
        ToolSpec(
            tool_id="nuclei_scan",
            tool_name="Nuclei",
            domain=Domain.WEB_APPLICATION,
            description="Nuclei template scanner. Real binary required.",
            input_schema=_schema(
                {
                    "target_url": {"type": "string"},
                    "operation": {"type": "string", "enum": ["version", "detect", "template_scan"]},
                    "templates": {"type": "array", "items": {"type": "string"}},
                },
                ["operation"],
            ),
            output_schema=_schema({"matches": {"type": "array"}}),
            execution_mode=ExecutionMode.BLOCKED_DEFAULT,
            execution_status="ADAPTER_READY",
            authorization_requirements=[
                "approval_ref",
                "approved_tool_ids",
                "allow_real_scanner_execution",
            ],
            timeout=300.0,
            adapter="adapter_nuclei",
            tool_kind=ToolKind.REAL_TOOL,
            executable_names=["nuclei"],
            version_args=["-version"],
            active_scan=True,
            observation_type="template_match",
        ),
        ToolSpec(
            tool_id="nikto_scan",
            tool_name="Nikto",
            domain=Domain.WEB_APPLICATION,
            description="Nikto web server assessment. Real install required.",
            input_schema=_schema(
                {
                    "target_url": {"type": "string"},
                    "operation": {"type": "string", "enum": ["version", "detect", "scan"]},
                },
                ["operation"],
            ),
            output_schema=_schema({"findings": {"type": "array"}}),
            execution_mode=ExecutionMode.BLOCKED_DEFAULT,
            execution_status="ADAPTER_READY",
            authorization_requirements=[
                "approval_ref",
                "approved_tool_ids",
                "allow_real_scanner_execution",
            ],
            timeout=300.0,
            adapter="adapter_nikto",
            tool_kind=ToolKind.REAL_TOOL,
            executable_names=["nikto", "nikto.pl"],
            version_args=["-Version"],
            active_scan=True,
            observation_type="web_alert",
        ),
        ToolSpec(
            tool_id="lynis_audit",
            tool_name="Lynis",
            domain=Domain.HOST_OS,
            description="Lynis host audit. Real install required.",
            input_schema=_schema(
                {
                    "operation": {"type": "string", "enum": ["version", "detect", "audit_system"]},
                    "profile": {"type": "string"},
                },
                ["operation"],
            ),
            output_schema=_schema({"warnings": {"type": "array"}}),
            execution_mode=ExecutionMode.BLOCKED_DEFAULT,
            execution_status="ADAPTER_READY",
            authorization_requirements=[
                "approval_ref",
                "approved_tool_ids",
                "allow_real_scanner_execution",
            ],
            timeout=600.0,
            adapter="adapter_lynis",
            tool_kind=ToolKind.REAL_TOOL,
            executable_names=["lynis"],
            version_args=["--version"],
            active_scan=True,
            observation_type="host_finding",
        ),
        ToolSpec(
            tool_id="prowler_scan",
            tool_name="Prowler",
            domain=Domain.CLOUD,
            description="Prowler cloud posture. Real install + lab cloud account required.",
            input_schema=_schema(
                {
                    "operation": {"type": "string", "enum": ["version", "detect", "cis_scan"]},
                    "provider": {"type": "string", "enum": ["aws", "azure", "gcp"]},
                    "account_ref": {"type": "string"},
                },
                ["operation"],
            ),
            output_schema=_schema({"checks": {"type": "array"}}),
            execution_mode=ExecutionMode.BLOCKED_DEFAULT,
            execution_status="ADAPTER_READY",
            authorization_requirements=[
                "approval_ref",
                "approved_tool_ids",
                "allow_real_scanner_execution",
            ],
            timeout=600.0,
            adapter="adapter_prowler",
            tool_kind=ToolKind.REAL_TOOL,
            executable_names=["prowler"],
            version_args=["-v"],
            active_scan=True,
            observation_type="cloud_check",
        ),
        # Explicit mock control tool — never used as silent fallback for REAL_TOOL
        ToolSpec(
            tool_id="mock_scanner_fixture",
            tool_name="Mock Scanner Fixture",
            domain=Domain.RESEARCH,
            description="Explicit MOCK_TOOL fixture. Must not be confused with REAL_TOOL scanners.",
            input_schema=_schema({"operation": {"type": "string"}, "message": {"type": "string"}}, ["operation"]),
            output_schema=_schema({"mock": {"type": "boolean"}}),
            execution_mode=ExecutionMode.READ_ONLY,
            execution_status="IMPLEMENTED",
            authorization_requirements=[],
            timeout=5.0,
            adapter="adapter_mock_fixture",
            tool_kind=ToolKind.MOCK_TOOL,
            active_scan=False,
            observation_type="mock_dry_run",
        ),
    ]
    return specs


class UnifiedToolRegistry:
    def __init__(self, specs: list[ToolSpec] | None = None):
        self._specs = {s.tool_id: s for s in (specs or build_default_specs())}
        if len(self._specs) != len(specs or build_default_specs()):
            raise ValueError("duplicate_tool_id")

    def get(self, tool_id: str) -> ToolSpec | None:
        return self._specs.get(tool_id)

    def require(self, tool_id: str) -> ToolSpec:
        spec = self.get(tool_id)
        if spec is None:
            raise KeyError(f"unknown_tool:{tool_id}")
        return spec

    def list(self) -> list[ToolSpec]:
        return list(self._specs.values())

    def by_kind(self, kind: ToolKind) -> list[ToolSpec]:
        return [s for s in self._specs.values() if s.tool_kind == kind]

    def ids(self) -> list[str]:
        return sorted(self._specs)
