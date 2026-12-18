"""Milestone C — Full chain: raw → observation → graph → candidates → verification."""

from __future__ import annotations

from typing import Any

from research.autonomous_assessment_v1.assessment import AssessmentRecord
from research.autonomous_assessment_v1.context_bridge import build_planner_evidence_pack
from research.autonomous_assessment_v1.corroboration_bridge import analyze_independence
from research.autonomous_assessment_v1.graph_bridge import update_evidence_graph
from research.autonomous_assessment_v1.review_workflow import queue_pending_reviews
from research.autonomous_assessment_v1.verification import (
    enqueue_human_review,
    ingest_scanner_alert,
    verify_finding,
)
from research.autonomous_execution_v1 import agent as auto_agent
from research.autonomous_execution_v1.session import ExecutionRecord


STAGE_ORDER = (
    "RAW_OUTPUT",
    "OBSERVATION_CAPTURE",
    "CAS_DUAL_WRITE",
    "CANDIDATE_FINDING",
    "VERIFICATION",
    "EVIDENCE_GRAPH_UPDATE",
    "CORROBORATION",
    "HUMAN_REVIEW_QUEUE",
    "EVIDENCE_PACK",
)


def run_evidence_intelligence_chain(
    assessment: AssessmentRecord,
    execution: ExecutionRecord,
    *,
    cas_receipt: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Connect every stage with auditable stage records. Never auto-CONFIRMED."""
    sess = assessment.auto_session()
    stages: list[dict[str, Any]] = []

    def _stage(name: str, **payload: Any) -> None:
        stages.append({"stage": name, **payload})
        assessment.append_activity(
            f"pipeline.{name.lower()}",
            summary=f"Evidence pipeline stage {name}",
            payload={"stage": name, **{k: v for k, v in payload.items() if k != "raw_preview"}},
            tool_id=execution.tool_id,
        )

    # 1) RAW
    _stage(
        "RAW_OUTPUT",
        execution_id=execution.execution_id,
        exit_code=execution.exit_code,
        stdout_bytes=len(execution.stdout or ""),
        stderr_bytes=len(execution.stderr or ""),
        is_simulation=execution.is_simulation,
        raw_preview=(execution.stdout or "")[:240],
    )

    # 2) Observation (session-local; idempotent if already captured)
    assessment.ooda_stage = "OBSERVATION_CAPTURE"
    existing = None
    if sess is not None and execution.observation_id:
        existing = next(
            (
                o
                for o in sess.observations
                if o.get("observation_id") == execution.observation_id
            ),
            None,
        )
    if existing is not None:
        obs = existing
    elif sess is not None:
        obs = auto_agent._capture_observation(sess, execution)  # noqa: SLF001
    else:
        obs = {
            "observation_id": execution.observation_id,
            "artifact_sha256": execution.artifact_sha256,
        }
    _stage(
        "OBSERVATION_CAPTURE",
        observation_id=obs.get("observation_id"),
        artifact_sha256=obs.get("artifact_sha256"),
    )

    # 3) CAS
    cas = cas_receipt or {
        "observation_id": execution.observation_id or obs.get("observation_id"),
        "artifact_sha256": execution.artifact_sha256 or obs.get("artifact_sha256"),
        "ok": True,
        "is_mock": execution.is_simulation,
    }
    if cas_receipt is None and execution.observation_id:
        # already dual-written elsewhere; still record stage
        pass
    _stage(
        "CAS_DUAL_WRITE",
        observation_id=cas.get("observation_id"),
        artifact_sha256=cas.get("artifact_sha256"),
        is_mock=cas.get("is_mock", execution.is_simulation),
    )

    # 4) Graph (after finding we update again — initial scaffold)
    assessment.ooda_stage = "EVIDENCE_UPDATE"

    # 5) Candidate finding from scanner/raw signal
    finding = ingest_scanner_alert(
        assessment,
        tool_id=execution.tool_id,
        observation_id=str(
            execution.observation_id or cas.get("observation_id") or obs.get("observation_id") or ""
        ),
        artifact_sha256=str(
            execution.artifact_sha256 or cas.get("artifact_sha256") or obs.get("artifact_sha256") or ""
        ),
        execution_id=execution.execution_id,
        is_simulation=execution.is_simulation,
    )
    _stage(
        "CANDIDATE_FINDING",
        finding_id=finding.finding_id,
        verification_state=finding.verification_state,
        confirmed=False,
    )

    # 6) Verification
    v = verify_finding(assessment, finding.finding_id)
    finding_obj = next(f for f in assessment.findings if f.finding_id == finding.finding_id)
    _stage(
        "VERIFICATION",
        finding_id=finding_obj.finding_id,
        verification_state=finding_obj.verification_state,
        confirmed=finding_obj.confirmed,
    )
    if finding_obj.verification_state == "HUMAN_REVIEW_REQUIRED":
        enqueue_human_review(assessment, finding_obj)

    # 7) Graph update with findings
    graph = update_evidence_graph(assessment)
    _stage(
        "EVIDENCE_GRAPH_UPDATE",
        n_nodes=graph.get("n_nodes"),
        n_edges=graph.get("n_edges"),
        human_confirmed_any=graph.get("human_confirmed_any"),
    )

    # 8) Corroboration
    corr = analyze_independence(assessment)
    _stage(
        "CORROBORATION",
        n_independent=corr.get("n_independent"),
        n_findings=corr.get("n_findings"),
    )

    # 9) Review queue
    queue = queue_pending_reviews(assessment)
    _stage("HUMAN_REVIEW_QUEUE", pending=len(queue.get("pending") or []), queued=queue.get("queued"))

    # 10) Planner evidence pack
    pack = build_planner_evidence_pack(assessment)
    _stage(
        "EVIDENCE_PACK",
        gaps=pack.get("evidence_gaps"),
        n_observations=len(pack.get("observations") or []),
    )

    assessment.milestones_enabled["C_evidence"] = True
    return {
        "ok": True,
        "stages": stages,
        "stage_order": list(STAGE_ORDER),
        "finding": finding_obj.to_dict(),
        "observation": obs,
        "cas": cas,
        "graph": {"n_nodes": graph.get("n_nodes"), "n_edges": graph.get("n_edges")},
        "corroboration": corr,
        "review_queue": queue,
        "evidence_pack": pack,
        "confirmed_any": False,
    }
