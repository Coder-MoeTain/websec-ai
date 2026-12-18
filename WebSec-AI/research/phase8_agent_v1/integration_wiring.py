"""Phase 9.1 — Integration wiring helpers.

Connects phase8_agent_v1 ↔ AssessmentRecord ↔ CAS dual-write ↔ CC activity.
Does not redesign architecture.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from research.autonomous_assessment_v1.assessment import (
    ASSESSMENT_STORE,
    AssessmentFinding,
    AssessmentRecord,
)
from research.autonomous_assessment_v1.cas_bridge import dual_write_execution
from research.autonomous_assessment_v1.states import VerificationState
from research.autonomous_execution_v1.events import utc_now
from research.autonomous_execution_v1.session import STORE as AUTO_STORE


def bind_assessment_record(
    *,
    objective: str,
    operator_id: str,
    obs_root: Path,
    target_url: str = "http://127.0.0.1:3000",
    max_iterations: int = 6,
) -> AssessmentRecord:
    """Create assessment store record used by Command Center activity APIs."""
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    rec = ASSESSMENT_STORE.create(
        objective=objective,
        operator_id=operator_id,
        mode="DRY_RUN",
        target_url=target_url,
        obs_root=obs_root,
        max_iterations=max_iterations,
    )
    return rec


def persist_execution_to_cas(
    assessment: AssessmentRecord,
    execution: dict[str, Any],
) -> dict[str, Any]:
    """Dual-write simulated/real execution into Observation Layer CAS.

    Phase 9.2: persistence is required for fully completed executions when
    assessment.obs_root is bound. Failures return persisted=False; callers must
    mark evidence_persistence_failed rather than silently completing.
    """
    if not assessment.obs_root:
        return {"ok": False, "error": "obs_root_absent", "persisted": False}
    # Allow CAS attempt when tool ran OK even if prior ok flag was cleared
    tool_ok = bool(execution.get("tool_ran_ok", execution.get("ok")))
    if not tool_ok:
        return {"ok": False, "error": "execution_not_ok", "persisted": False}
    # Do not pre-declare a local content hash: cas_bridge wraps a different
    # JSON envelope, so declared≠receipt would false-fail write proof.
    predeclared = execution.get("artifact_sha256")
    try:
        receipt = dual_write_execution(
            assessment,
            execution_id=str(execution["execution_id"]),
            tool_id=str(execution["tool_id"]),
            stdout=str(execution.get("stdout") or ""),
            stderr=str(execution.get("stderr") or ""),
            exit_code=execution.get("exit_code"),
            is_simulation=bool(execution.get("is_simulation", True)),
            artifact_sha256=None,
            observation_id=None,
            arguments=dict(execution.get("arguments") or {}),
            authorization_id=execution.get("authorization_id"),
        )
    except Exception as exc:  # noqa: BLE001 — preserve partial execution record
        execution["local_content_sha256"] = predeclared
        execution["cas_persisted"] = False
        execution["evidence_persistence_failed"] = True
        execution["cas_receipt"] = {"ok": False, "errors": [str(exc)[:240]]}
        return {
            "ok": False,
            "persisted": False,
            "error": "cas_dual_write_exception",
            "receipt": execution["cas_receipt"],
        }
    # Canonical identities come from CAS receipt after successful write
    if receipt.get("observation_id"):
        execution["observation_id"] = receipt["observation_id"]
    if receipt.get("artifact_sha256"):
        execution["artifact_sha256"] = receipt["artifact_sha256"]
    execution["local_content_sha256"] = predeclared
    execution["cas_receipt"] = receipt
    status = str(receipt.get("status") or "").upper()
    persisted = bool(receipt.get("ok")) and bool(receipt.get("artifact_ref")) and status in {
        "SUCCESS",
        "IDEMPOTENT_REPLAY",
    }
    execution["cas_persisted"] = persisted
    execution["artifact_ref"] = receipt.get("artifact_ref")
    if not persisted:
        execution["evidence_persistence_failed"] = True
    return {"ok": persisted, "persisted": persisted, "receipt": receipt}


def mirror_backend_event_to_assessment(
    assessment: AssessmentRecord,
    event: dict[str, Any],
) -> dict[str, Any]:
    """Mirror auth/orchestrator backend events into assessment.activity for CC."""
    et = str(event.get("event_type") or "agent_event")
    payload = dict(event.get("payload") or {})
    # Avoid nesting huge executions
    if "execution" in payload and isinstance(payload["execution"], dict):
        payload["execution"] = {
            k: payload["execution"].get(k)
            for k in (
                "execution_id",
                "tool_id",
                "observation_id",
                "artifact_sha256",
                "ok",
                "status",
            )
        }
    return assessment.append_activity(
        et.replace(".", "_")[:80],
        summary=str(payload.get("summary") or et),
        payload={"backend_event": event.get("event_id"), **payload},
        tool_id=payload.get("tool_id"),
        record_kind="RECORDED",
    )


def ingest_verified_findings(
    assessment: AssessmentRecord,
    verification: dict[str, Any],
) -> list[AssessmentFinding]:
    """Attach normalized/verified findings to assessment (never auto-CONFIRMED)."""
    created: list[AssessmentFinding] = []
    for row in verification.get("findings") or []:
        state = str(row.get("verification_status") or VerificationState.SCANNER_REPORTED.value)
        allowed = {s.value for s in VerificationState}
        if state == "DUPLICATE":
            state = VerificationState.CANDIDATE.value
        elif state == "UNSUPPORTED_CLAIM":
            state = VerificationState.UNVERIFIABLE.value
        elif state not in allowed:
            state = VerificationState.SCANNER_REPORTED.value
        finding = AssessmentFinding(
            finding_id=str(row["finding_id"]),
            assessment_id=assessment.assessment_id,
            title=str(row.get("title") or row["finding_id"]),
            tool_id=str(row.get("tool_id") or "unknown"),
            verification_state=state,
            observation_ids=[str(row["observation_reference"])]
            if row.get("observation_reference")
            else [],
            artifact_sha256s=[str(row["raw_evidence_reference"])]
            if row.get("raw_evidence_reference")
            else [],
            execution_ids=[str(row["execution_id"])] if row.get("execution_id") else [],
            is_simulation=bool(row.get("is_simulation", True)),
            independent_sources=1,
            confirmed=False,
            system_prediction="POSITIVE",
            evidence_notes=["phase9_1_wired_from_verification_engine"],
        )
        assessment.findings.append(finding)
        created.append(finding)
    assessment.append_activity(
        "findings_ingested",
        summary=f"Ingested {len(created)} verified finding rows",
        payload={"n": len(created)},
        record_kind="RECORDED",
    )
    return created


def evidence_identity_snapshot(executions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Stable execution/evidence identities for checkpoints."""
    rows = []
    for e in executions:
        rows.append(
            {
                "execution_id": e.get("execution_id"),
                "observation_id": e.get("observation_id"),
                "artifact_sha256": e.get("artifact_sha256"),
                "artifact_ref": e.get("artifact_ref"),
                "tool_id": e.get("tool_id"),
                "cas_persisted": bool(e.get("cas_persisted")),
                "evidence_persistence_failed": bool(e.get("evidence_persistence_failed")),
                "partial_execution": bool(e.get("partial_execution")),
                "authorization_id": e.get("authorization_id"),
                "recovery": e.get("recovery"),
            }
        )
    return rows
