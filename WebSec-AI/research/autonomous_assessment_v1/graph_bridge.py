"""Milestone C — Map assessment executions into EvidenceGraph (+ snapshot)."""

from __future__ import annotations

from typing import Any

from research.autonomous_assessment_v1.assessment import AssessmentRecord
from research.evidence_graph_v1.graph import EvidenceGraph
from research.evidence_graph_v1.ids import stable_id
from research.evidence_graph_v1.schemas import (
    GraphNode,
    NodeType,
    ProvenanceBlock,
    RelType,
)


def update_evidence_graph(assessment: AssessmentRecord) -> dict[str, Any]:
    g = EvidenceGraph()
    g.meta["source"] = "autonomous_assessment_v1"
    g.meta["assessment_id"] = assessment.assessment_id

    run_id = stable_id("AssessmentRun", assessment.assessment_id)
    g.upsert_node(
        GraphNode(
            node_id=run_id,
            node_type=NodeType.AssessmentRun,
            attributes={
                "assessment_id": assessment.assessment_id,
                "target": assessment.target_url,
                "mode": assessment.mode,
                "is_simulation": assessment.mode in {"DRY_RUN", "MOCK"},
            },
            provenance=ProvenanceBlock(producer="autonomous_assessment_v1.graph_bridge"),
        )
    )

    sess = assessment.auto_session()
    executions = list(sess.executions) if sess else []

    for ex in executions:
        te_id = stable_id("ToolExecution", ex.execution_id)
        g.upsert_node(
            GraphNode(
                node_id=te_id,
                node_type=NodeType.ToolExecution,
                attributes={
                    "tool_id": ex.tool_id,
                    "execution_id": ex.execution_id,
                    "is_simulation": ex.is_simulation,
                    "scanners_executed": ex.scanners_executed,
                    "status": ex.status,
                },
                provenance=ProvenanceBlock(
                    source_execution_id=ex.execution_id,
                    artifact_sha256=ex.artifact_sha256,
                    observation_id=ex.observation_id,
                    producer="autonomous_assessment_v1.graph_bridge",
                ),
            )
        )
        g.add_edge(RelType.EXECUTED_BY, run_id, te_id)
        if ex.observation_id:
            obs_id = stable_id("Observation", ex.observation_id)
            g.upsert_node(
                GraphNode(
                    node_id=obs_id,
                    node_type=NodeType.Observation,
                    attributes={
                        "observation_id": ex.observation_id,
                        "artifact_sha256": ex.artifact_sha256,
                        "is_simulation": ex.is_simulation,
                    },
                    provenance=ProvenanceBlock(
                        source_execution_id=ex.execution_id,
                        artifact_sha256=ex.artifact_sha256,
                        observation_id=ex.observation_id,
                    ),
                )
            )
            g.add_edge(RelType.DERIVED_FROM, obs_id, te_id)

    for finding in assessment.findings:
        if finding.duplicate_of:
            continue
        cf_id = stable_id("CandidateFinding", finding.finding_id)
        g.upsert_node(
            GraphNode(
                node_id=cf_id,
                node_type=NodeType.CandidateFinding,
                attributes={
                    "finding_id": finding.finding_id,
                    "title": finding.title,
                    "verification_state": finding.verification_state,
                    "confirmed": bool(finding.confirmed),
                    "is_simulation": finding.is_simulation,
                },
            )
        )
        for oid in finding.observation_ids:
            obs_nid = stable_id("Observation", oid)
            if g.get_node(obs_nid):
                g.add_edge(RelType.SUPPORTED_BY, cf_id, obs_nid)
        if finding.verification_state == "HUMAN_REVIEW_REQUIRED":
            hr_id = stable_id("HumanReview", finding.finding_id)
            g.upsert_node(
                GraphNode(
                    node_id=hr_id,
                    node_type=NodeType.HumanReview,
                    attributes={
                        "status": "pending_human_review",
                        "finding_id": finding.finding_id,
                    },
                )
            )
            g.add_edge(RelType.REVIEWED_AS, cf_id, hr_id)

    snap = {
        "schema_version": "websec_evidence_graph_v1.0.0",
        "assessment_id": assessment.assessment_id,
        "nodes": [n.model_dump(mode="json") for n in g.nodes.values()],
        "edges": [e.model_dump(mode="json") for e in g.edges.values()],
        "human_confirmed_any": any(f.confirmed for f in assessment.findings),
        "n_nodes": len(g.nodes),
        "n_edges": len(g.edges),
    }
    assessment.evidence_graph_snapshot = snap
    assessment.milestones_enabled["C_evidence"] = True
    assessment.append_activity(
        "evidence_graph_updated",
        summary=f"Graph nodes={len(g.nodes)} edges={len(g.edges)}",
        payload={"n_nodes": len(g.nodes), "n_edges": len(g.edges)},
        record_kind="DERIVED_SUMMARY",
    )
    return snap
