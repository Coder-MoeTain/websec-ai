"""Milestone C — Evidence context packs for planner prompts (cite-only IDs)."""

from __future__ import annotations

from typing import Any

from research.autonomous_assessment_v1.assessment import AssessmentRecord


def build_planner_evidence_pack(assessment: AssessmentRecord, *, max_items: int = 8) -> dict[str, Any]:
    """Compact evidence pack for FROZEN prompts — observation/finding IDs only.

    Model text is never treated as independent evidence.
    """
    sess = assessment.auto_session()
    observations = list(sess.observations) if sess else []
    executions = list(sess.executions) if sess else []
    findings = [f.to_dict() for f in assessment.findings if not f.duplicate_of]

    obs_refs = [
        {
            "observation_id": o.get("observation_id"),
            "tool_id": o.get("tool_id"),
            "artifact_sha256": o.get("artifact_sha256"),
            "is_simulation": o.get("is_simulation", True),
            "verification_status": o.get("verification_status"),
        }
        for o in observations[-max_items:]
    ]
    exec_refs = [
        {
            "execution_id": e.execution_id,
            "tool_id": e.tool_id,
            "status": e.status,
            "is_simulation": e.is_simulation,
            "scanners_executed": e.scanners_executed,
        }
        for e in executions[-max_items:]
    ]
    finding_refs = [
        {
            "finding_id": f["finding_id"],
            "tool_id": f["tool_id"],
            "verification_state": f["verification_state"],
            "observation_ids": f["observation_ids"],
            "independent_sources": f["independent_sources"],
            "confirmed": False,
        }
        for f in findings[-max_items:]
    ]

    gaps: list[str] = []
    done = {e.tool_id for e in executions if e.status in {"COMPLETED", "DRY_RUN_SIMULATED"}}
    if "echo_probe" not in done:
        gaps.append("missing_baseline_echo_probe")
    if "nmap_scan" not in done:
        gaps.append("missing_lab_port_discovery")
    if "zap_passive_or_active" not in done:
        gaps.append("missing_passive_web_surface")
    if not findings:
        gaps.append("no_candidate_findings_yet")

    pack = {
        "schema_version": "websec_assessment_evidence_pack_v1.0.0",
        "assessment_id": assessment.assessment_id,
        "target_url": assessment.target_url,
        "observations": obs_refs,
        "executions": exec_refs,
        "findings": finding_refs,
        "evidence_gaps": gaps,
        "graph_node_count": len((assessment.evidence_graph_snapshot or {}).get("nodes") or []),
        "rules": [
            "Cite only observation_id / artifact_sha256 / finding_id from this pack",
            "Model explanations are not independent evidence",
            "Never mark HUMAN_CONFIRMED",
            "Same execution chain is not independent corroboration",
        ],
    }
    assessment.evidence_packs = getattr(assessment, "evidence_packs", []) or []
    assessment.evidence_packs.append(pack)
    assessment.append_activity(
        "evidence_pack_built",
        summary=f"Evidence pack gaps={len(gaps)} findings={len(finding_refs)}",
        payload={
            "n_observations": len(obs_refs),
            "n_findings": len(finding_refs),
            "gaps": gaps,
        },
        record_kind="DERIVED_SUMMARY",
    )
    return pack
