"""Unified tool registry — metadata + lifecycle; does not grant live execution."""

from __future__ import annotations

from typing import Any

from research.agent.foundation.schemas import (
    AvailabilityStatus,
    Domain,
    ExecutionMode,
    PermissionLevel,
    ToolDefinition,
)
def _schema(props: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {"type": "object", "properties": props, "required": required or [], "additionalProperties": False}


def build_default_definitions() -> list[ToolDefinition]:
    defs: list[ToolDefinition] = [
        # Existing passive / read-only tools (IMPLEMENTED + wired to live handlers in dry/read modes)
        ToolDefinition(
            tool_id="rag_retrieve",
            tool_name="RAG Retrieve",
            domain=Domain.THREAT_INTELLIGENCE,
            description="Retrieve cybersecurity KB documents (MITRE/NVD/OWASP/CWE/UNSW).",
            input_schema=_schema(
                {"query": {"type": "string"}, "top_k": {"type": "integer", "minimum": 1, "maximum": 20}},
                ["query"],
            ),
            output_schema=_schema({"n_hits": {"type": "integer"}, "docs": {"type": "array"}}),
            execution_mode=ExecutionMode.READ_ONLY,
            permission_level=PermissionLevel.READ,
            availability_status=AvailabilityStatus.DRY_RUN_TESTED,
            timeout=60.0,
            supported_operations=["retrieve"],
            provenance_requirements=["doc_id", "source", "match"],
            adapter_id="adapter_rag_ti",
            aliases=["cyber_kb_retrieve"],
        ),
        ToolDefinition(
            tool_id="rag_query",
            tool_name="RAG Query",
            domain=Domain.THREAT_INTELLIGENCE,
            description="Evidence-grounded RAG query (generate optional; default gated).",
            input_schema=_schema(
                {"query": {"type": "string"}, "generate": {"type": "boolean"}},
                ["query"],
            ),
            output_schema=_schema({"answer": {"type": "string"}, "verification_status": {"type": "string"}}),
            execution_mode=ExecutionMode.READ_ONLY,
            permission_level=PermissionLevel.READ,
            availability_status=AvailabilityStatus.DRY_RUN_TESTED,
            timeout=120.0,
            supported_operations=["query"],
            provenance_requirements=["evidence", "verification"],
            adapter_id="adapter_rag_ti",
        ),
        ToolDefinition(
            tool_id="platform_status",
            tool_name="Platform Status",
            domain=Domain.PLATFORM,
            description="Read platform readiness / GPU / checkpoint status.",
            input_schema=_schema({}),
            output_schema=_schema({"status": {"type": "object"}}),
            execution_mode=ExecutionMode.READ_ONLY,
            permission_level=PermissionLevel.READ,
            availability_status=AvailabilityStatus.IMPLEMENTED,
            timeout=30.0,
            supported_operations=["status"],
            provenance_requirements=[],
            adapter_id="adapter_passive_platform",
        ),
        ToolDefinition(
            tool_id="dataset_summary",
            tool_name="Dataset Summary",
            domain=Domain.PLATFORM,
            description="Summarize validated dataset coverage.",
            input_schema=_schema({}),
            output_schema=_schema({"summary": {"type": "object"}}),
            execution_mode=ExecutionMode.READ_ONLY,
            permission_level=PermissionLevel.READ,
            availability_status=AvailabilityStatus.IMPLEMENTED,
            timeout=30.0,
            supported_operations=["summary"],
            provenance_requirements=[],
            adapter_id="adapter_passive_platform",
        ),
        ToolDefinition(
            tool_id="code_detect",
            tool_name="Code Detect",
            domain=Domain.PASSIVE,
            description="Local passive code detection (CPU).",
            input_schema=_schema(
                {"source_code": {"type": "string"}, "device": {"type": "string"}},
                ["source_code"],
            ),
            output_schema=_schema({"detections": {"type": "array"}}),
            execution_mode=ExecutionMode.READ_ONLY,
            permission_level=PermissionLevel.PASSIVE,
            availability_status=AvailabilityStatus.IMPLEMENTED,
            timeout=120.0,
            supported_operations=["detect"],
            provenance_requirements=["model_version"],
            adapter_id="adapter_passive_platform",
        ),
        ToolDefinition(
            tool_id="passive_job_status",
            tool_name="Passive Job Status",
            domain=Domain.PASSIVE,
            description="Check passive assessment job status.",
            input_schema=_schema({"job_id": {"type": "string"}}, ["job_id"]),
            output_schema=_schema({"status": {"type": "string"}}),
            execution_mode=ExecutionMode.READ_ONLY,
            permission_level=PermissionLevel.PASSIVE,
            availability_status=AvailabilityStatus.IMPLEMENTED,
            timeout=30.0,
            supported_operations=["status"],
            provenance_requirements=["job_id"],
            adapter_id="adapter_passive_platform",
        ),
        ToolDefinition(
            tool_id="passive_assessment_upload",
            tool_name="Passive Assessment Upload",
            domain=Domain.PASSIVE,
            description="Upload passive evidence package (no active scan).",
            input_schema=_schema(
                {"evidence": {"type": "object"}, "kind": {"type": "string"}, "actor": {"type": "string"}},
                ["evidence"],
            ),
            output_schema=_schema({"job_id": {"type": "string"}}),
            execution_mode=ExecutionMode.READ_ONLY,
            permission_level=PermissionLevel.PASSIVE,
            availability_status=AvailabilityStatus.IMPLEMENTED,
            timeout=60.0,
            supported_operations=["upload"],
            provenance_requirements=["evidence_hash"],
            adapter_id="adapter_passive_platform",
        ),
        ToolDefinition(
            tool_id="evaluate_threshold",
            tool_name="Evaluate Threshold",
            domain=Domain.PLATFORM,
            description="Evaluate detection thresholds / calibration.",
            input_schema=_schema({}),
            output_schema=_schema({"metrics": {"type": "object"}}),
            execution_mode=ExecutionMode.READ_ONLY,
            permission_level=PermissionLevel.READ,
            availability_status=AvailabilityStatus.IMPLEMENTED,
            timeout=60.0,
            supported_operations=["evaluate"],
            provenance_requirements=[],
            adapter_id="adapter_passive_platform",
        ),
        ToolDefinition(
            tool_id="research_dataset_audit",
            tool_name="Research Dataset Audit",
            domain=Domain.PLATFORM,
            description="Research dataset audit (default run=false uses cached results).",
            input_schema=_schema({"run": {"type": "boolean"}}),
            output_schema=_schema({"audit": {"type": "object"}}),
            execution_mode=ExecutionMode.READ_ONLY,
            permission_level=PermissionLevel.READ,
            availability_status=AvailabilityStatus.IMPLEMENTED,
            timeout=120.0,
            supported_operations=["audit"],
            provenance_requirements=[],
            adapter_id="adapter_passive_platform",
        ),
        # Future active / external tools — REGISTERED + dry-run mocks only; LIVE blocked
        ToolDefinition(
            tool_id="nmap_scan",
            tool_name="Nmap",
            domain=Domain.NETWORK,
            description="Network discovery / port scan (ACTIVE — blocked live; dry-run mock only).",
            input_schema=_schema(
                {
                    "target": {"type": "string"},
                    "operation": {"type": "string", "enum": ["ping_sweep", "port_scan", "service_detect"]},
                    "ports": {"type": "string"},
                },
                ["target", "operation"],
            ),
            output_schema=_schema({"hosts": {"type": "array"}, "ports": {"type": "array"}}),
            execution_mode=ExecutionMode.DRY_RUN,
            permission_level=PermissionLevel.ACTIVE_SCAN,
            availability_status=AvailabilityStatus.DRY_RUN_TESTED,
            timeout=5.0,
            supported_operations=["ping_sweep", "port_scan", "service_detect"],
            provenance_requirements=["tool_version", "command_template"],
            adapter_id="adapter_nmap",
            active_scan=True,
            notes="Task 6.6 authorization deferred. Live execution always BLOCKED.",
        ),
        ToolDefinition(
            tool_id="zap_passive_or_active",
            tool_name="OWASP ZAP",
            domain=Domain.WEB_APPLICATION,
            description="OWASP ZAP web assessment (active modes blocked).",
            input_schema=_schema(
                {
                    "target_url": {"type": "string"},
                    "operation": {"type": "string", "enum": ["spider", "passive_scan", "active_scan"]},
                },
                ["target_url", "operation"],
            ),
            output_schema=_schema({"alerts": {"type": "array"}}),
            execution_mode=ExecutionMode.DRY_RUN,
            permission_level=PermissionLevel.ACTIVE_SCAN,
            availability_status=AvailabilityStatus.DRY_RUN_TESTED,
            timeout=5.0,
            supported_operations=["spider", "passive_scan", "active_scan"],
            provenance_requirements=["zap_version"],
            adapter_id="adapter_zap",
            active_scan=True,
        ),
        ToolDefinition(
            tool_id="nikto_scan",
            tool_name="Nikto",
            domain=Domain.WEB_APPLICATION,
            description="Nikto web server scanner (active — blocked live).",
            input_schema=_schema(
                {"target_url": {"type": "string"}, "operation": {"type": "string", "enum": ["scan"]}},
                ["target_url", "operation"],
            ),
            output_schema=_schema({"findings": {"type": "array"}}),
            execution_mode=ExecutionMode.DRY_RUN,
            permission_level=PermissionLevel.ACTIVE_SCAN,
            availability_status=AvailabilityStatus.DRY_RUN_TESTED,
            timeout=5.0,
            supported_operations=["scan"],
            provenance_requirements=["nikto_version"],
            adapter_id="adapter_nikto",
            active_scan=True,
        ),
        ToolDefinition(
            tool_id="nuclei_scan",
            tool_name="Nuclei",
            domain=Domain.WEB_APPLICATION,
            description="Nuclei template scan (active — blocked live).",
            input_schema=_schema(
                {
                    "target_url": {"type": "string"},
                    "operation": {"type": "string", "enum": ["template_scan"]},
                    "templates": {"type": "array", "items": {"type": "string"}},
                },
                ["target_url", "operation"],
            ),
            output_schema=_schema({"matches": {"type": "array"}}),
            execution_mode=ExecutionMode.DRY_RUN,
            permission_level=PermissionLevel.ACTIVE_SCAN,
            availability_status=AvailabilityStatus.DRY_RUN_TESTED,
            timeout=5.0,
            supported_operations=["template_scan"],
            provenance_requirements=["nuclei_version", "template_ids"],
            adapter_id="adapter_nuclei",
            active_scan=True,
        ),
        ToolDefinition(
            tool_id="lynis_audit",
            tool_name="Lynis",
            domain=Domain.HOST_OS,
            description="Lynis host audit (local host tooling — dry-run mock; no shell).",
            input_schema=_schema(
                {"operation": {"type": "string", "enum": ["audit_system"]}, "profile": {"type": "string"}},
                ["operation"],
            ),
            output_schema=_schema({"warnings": {"type": "array"}, "suggestions": {"type": "array"}}),
            execution_mode=ExecutionMode.DRY_RUN,
            permission_level=PermissionLevel.ACTIVE_SCAN,
            availability_status=AvailabilityStatus.DRY_RUN_TESTED,
            timeout=5.0,
            supported_operations=["audit_system"],
            provenance_requirements=["lynis_version"],
            adapter_id="adapter_lynis",
            active_scan=True,
            notes="No arbitrary shell; mock only in 6.26.",
        ),
        ToolDefinition(
            tool_id="prowler_scan",
            tool_name="Prowler",
            domain=Domain.CLOUD,
            description="Prowler cloud misconfiguration assessment (blocked live).",
            input_schema=_schema(
                {
                    "operation": {"type": "string", "enum": ["cis_scan"]},
                    "provider": {"type": "string", "enum": ["aws", "azure", "gcp"]},
                    "account_ref": {"type": "string"},
                },
                ["operation", "provider"],
            ),
            output_schema=_schema({"checks": {"type": "array"}}),
            execution_mode=ExecutionMode.DRY_RUN,
            permission_level=PermissionLevel.ACTIVE_SCAN,
            availability_status=AvailabilityStatus.DRY_RUN_TESTED,
            timeout=5.0,
            supported_operations=["cis_scan"],
            provenance_requirements=["prowler_version", "provider"],
            adapter_id="adapter_prowler",
            active_scan=True,
        ),
    ]
    return defs


class ToolRegistry:
    def __init__(self, definitions: list[ToolDefinition] | None = None):
        self._defs = {d.tool_id: d for d in (definitions or build_default_definitions())}
        self._alias: dict[str, str] = {}
        for d in self._defs.values():
            for a in d.aliases:
                self._alias[a] = d.tool_id
            self._alias[d.tool_name.lower()] = d.tool_id

    def get(self, tool_id: str) -> ToolDefinition | None:
        key = (tool_id or "").strip()
        if key in self._defs:
            return self._defs[key]
        mapped = self._alias.get(key) or self._alias.get(key.lower())
        return self._defs.get(mapped) if mapped else None

    def resolve_id(self, tool_id: str) -> str | None:
        d = self.get(tool_id)
        return d.tool_id if d else None

    def list_tools(self) -> list[dict[str, Any]]:
        return [d.model_dump() for d in self._defs.values()]

    def validate_definition(self, d: ToolDefinition) -> list[str]:
        errors: list[str] = []
        if not d.tool_id:
            errors.append("missing tool_id")
        if not d.tool_name:
            errors.append("missing tool_name")
        if not d.input_schema:
            errors.append("missing input_schema")
        if not d.supported_operations:
            errors.append("missing supported_operations")
        if d.availability_status == AvailabilityStatus.LIVE_EXECUTION_APPROVED:
            errors.append("LIVE_EXECUTION_APPROVED is not permitted in Task 6.26")
        if d.execution_mode == ExecutionMode.LIVE and d.active_scan:
            errors.append("live active_scan tools are not permitted in Task 6.26")
        return errors

    def validate_all(self) -> dict[str, list[str]]:
        return {tid: self.validate_definition(d) for tid, d in self._defs.items() if self.validate_definition(d)}

    def status_summary(self) -> dict[str, Any]:
        by_status: dict[str, int] = {}
        by_domain: dict[str, int] = {}
        for d in self._defs.values():
            by_status[d.availability_status.value] = by_status.get(d.availability_status.value, 0) + 1
            by_domain[d.domain.value] = by_domain.get(d.domain.value, 0) + 1
        return {
            "n_tools": len(self._defs),
            "by_availability_status": by_status,
            "by_domain": by_domain,
            "active_live_approved": 0,
            "task_6_6_authorization": "deferred",
            "definition_errors": self.validate_all(),
        }


_DEFAULT: ToolRegistry | None = None


def get_default_registry() -> ToolRegistry:
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = ToolRegistry()
    return _DEFAULT
