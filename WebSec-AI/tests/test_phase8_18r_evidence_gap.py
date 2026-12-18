"""Phase 8.18R — minimal evidence-gap remediation regressions (offline)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE, AssessmentFinding
from research.autonomous_assessment_v1.evidence_integrity_audit import (
    audit_evidence_provenance,
    audit_replay,
    classify_cas_receipt,
    probe_blob_recovery,
)
from research.autonomous_assessment_v1.states import VerificationState
from research.autonomous_execution_v1.session import STORE as AUTO_STORE
from research.observation_layer_v1.paths import ensure_layout


@pytest.fixture(autouse=True)
def _clear():
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    yield
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()


def _rec(tmp_path: Path):
    return ASSESSMENT_STORE.create(
        objective="p818r",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=tmp_path / "obs",
    )


def test_classify_write_proof_vs_projected():
    wp = classify_cas_receipt(
        {
            "ok": True,
            "artifact_ref": "sha256:" + "a" * 64,
            "artifact_sha256": "a" * 64,
            "status": "SUCCESS",
        }
    )
    assert wp["write_proof"] is True
    assert wp["class"] == "WRITE_PROOF"
    proj = classify_cas_receipt(
        {"ok": True, "observation_id": "obs_x", "artifact_sha256": "b" * 64}
    )
    assert proj["write_proof"] is False
    assert proj["projected"] is True
    assert proj["class"] == "PROJECTED_RECEIPT"


def test_missing_blob_not_recoverable(tmp_path: Path):
    root = ensure_layout(tmp_path / "obs")
    probe = probe_blob_recovery(root, "c" * 64)
    assert probe["recoverable"] is False
    assert probe["status"] == "NOT_RECOVERABLE"
    assert probe["reason"] in {
        "no_cas_blob_journal_or_orphan",
        "no_cas_blob_journal_or_orphan_or_alternate",
    }


def test_metadata_only_blob_not_recoverable(tmp_path: Path):
    root = ensure_layout(tmp_path / "obs")
    sha = "e" * 64
    (root / "orphans").mkdir(parents=True, exist_ok=True)
    (root / "orphans" / "j.json").write_text(
        json.dumps(
            {
                "phase": "observation_failed",
                "artifact_sha256": sha,
                "orphan_artifact_ref": f"sha256:{sha}",
            }
        ),
        encoding="utf-8",
    )
    probe = probe_blob_recovery(root, sha)
    assert probe["recoverable"] is False
    assert probe["status"] == "METADATA_ONLY_NOT_RECOVERABLE"
    assert probe["evidence"]


def test_orphan_receipt_retained(tmp_path: Path):
    rec = _rec(tmp_path)
    rec.findings.append(
        AssessmentFinding(
            finding_id="find_1",
            assessment_id=rec.assessment_id,
            title="t",
            tool_id="echo_probe",
            verification_state=VerificationState.CANDIDATE.value,
            observation_ids=["obs_1"],
            artifact_sha256s=["a" * 64],
            execution_ids=["e1"],
            is_simulation=True,
            independent_sources=1,
            system_prediction="POSITIVE",
        )
    )
    rec.cas_receipts.append(
        {"ok": True, "observation_id": "obs_orphan", "artifact_sha256": "d" * 64}
    )
    wp = audit_evidence_provenance(rec)
    assert wp["orphan_receipts_retained"] is True
    assert wp["n_orphan_receipts"] >= 1
    assert all(o.get("retained_in_audit") for o in wp["orphan_receipts"])


def test_replay_resolves_via_observation_id(tmp_path: Path):
    rec = _rec(tmp_path)
    rec.findings.append(
        AssessmentFinding(
            finding_id="find_link",
            assessment_id=rec.assessment_id,
            title="t",
            tool_id="nmap_scan",
            verification_state=VerificationState.CANDIDATE.value,
            observation_ids=["obs_link"],
            artifact_sha256s=["a" * 64],
            execution_ids=["e_link"],
            is_simulation=True,
            independent_sources=1,
            system_prediction="POSITIVE",
        )
    )
    rec.append_activity(
        "pipeline.observation_capture",
        summary="obs only",
        payload={"observation_id": "obs_link", "execution_id": "e_link"},
        tool_id="nmap_scan",
    )
    wp = audit_replay(rec)
    assert wp["n_resolved_links"] >= 1
    assert any(r.get("resolved_via") == "observation_id" for r in wp["resolved_links"])
    assert wp["missing_links"] == []
