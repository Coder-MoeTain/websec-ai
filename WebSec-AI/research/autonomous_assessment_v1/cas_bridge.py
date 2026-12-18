"""Dual-write observations into Observation Layer CAS (mock/simulation labeled)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from research.autonomous_assessment_v1.assessment import AssessmentRecord
from research.observation_layer_v1.dual_write import DualWriteCoordinator
from research.observation_layer_v1.schemas import (
    DualWriteRequest,
    ExecutionStatus,
    Provenance,
)


def dual_write_execution(
    assessment: AssessmentRecord,
    *,
    execution_id: str,
    tool_id: str,
    stdout: str,
    stderr: str,
    exit_code: int | None,
    is_simulation: bool,
    artifact_sha256: str | None,
    observation_id: str | None,
    arguments: dict[str, Any],
    authorization_id: str | None,
) -> dict[str, Any]:
    root = Path(assessment.obs_root) if assessment.obs_root else None
    coord = DualWriteCoordinator(root=root)
    payload = {
        "schema_version": "websec_assessment_execution_artifact_v1.0.0",
        "assessment_id": assessment.assessment_id,
        "session_id": assessment.session_id,
        "execution_id": execution_id,
        "tool_id": tool_id,
        "arguments": arguments,
        "authorization_id": authorization_id,
        "exit_code": exit_code,
        "stdout": stdout,
        "stderr": stderr,
        "is_simulation": is_simulation,
        "artifact_sha256_declared": artifact_sha256,
        "observation_id_declared": observation_id,
        "note": (
            "DRY_RUN/MOCK simulation artifact — not real scanner evidence"
            if is_simulation
            else "Live execution artifact"
        ),
    }
    raw = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
    req = DualWriteRequest(
        assessment_id=assessment.assessment_id,
        execution_id=execution_id,
        tool_id=tool_id,
        observation_type="mock_dry_run" if is_simulation else "generic_tool_result",
        target_reference=assessment.target_url,
        normalized_data={
            "tool_id": tool_id,
            "is_simulation": is_simulation,
            "exit_code": exit_code,
        },
        raw_bytes=raw,
        media_type="application/json",
        execution_status=ExecutionStatus.DRY_RUN if is_simulation else ExecutionStatus.COMPLETED,
        provenance=Provenance(
            producer="autonomous_assessment_v1.cas_bridge",
            sources=[
                {
                    "kind": "execution",
                    "execution_id": execution_id,
                    "authorization_id": authorization_id,
                }
            ],
        ),
        confidence=0.2 if is_simulation else 0.5,
        limitations=["simulation_not_scanner_evidence"] if is_simulation else [],
        summary=f"{tool_id} execution capture",
        is_mock=is_simulation,
        observation_id=observation_id,
    )
    receipt = coord.dual_write(req)
    status_val = receipt.status.value if hasattr(receipt.status, "value") else str(receipt.status)
    declared = artifact_sha256
    receipt_sha = receipt.artifact_sha256
    # Phase 8.16: compare declared vs receipt when a prior sha was supplied
    declared_match: bool | None
    if declared:
        declared_match = declared == receipt_sha
    else:
        declared_match = None
    errors = list(receipt.errors or [])
    ok = status_val in {"SUCCESS", "IDEMPOTENT_REPLAY"}
    if declared_match is False:
        errors.append("declared_artifact_sha256_mismatch")
        # Do not treat mismatch as silent success at assessment layer
        ok = False
    out = {
        "ok": ok,
        "observation_id": receipt.observation_id,
        "artifact_ref": receipt.artifact_ref,
        "artifact_sha256": receipt_sha,
        "artifact_sha256_declared": declared,
        "declared_sha_match": declared_match,
        "status": status_val if declared_match is not False else "DECLARED_SHA_MISMATCH",
        "is_mock": is_simulation,
        "errors": errors,
    }
    assessment.cas_receipts.append(out)
    assessment.append_activity(
        "observation_stored",
        summary=f"CAS dual-write for {tool_id}",
        payload=out,
        tool_id=tool_id,
    )
    return out
