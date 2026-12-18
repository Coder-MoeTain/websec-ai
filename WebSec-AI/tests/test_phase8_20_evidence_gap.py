"""Phase 8.20 — minimal evidence-gap remediation regressions (offline)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE, AssessmentFinding
from research.autonomous_assessment_v1.evidence_gap_remediation import (
    remediate_assessment_evidence_gaps,
    restore_cas_blob_from_alternate,
)
from research.autonomous_assessment_v1.evidence_integrity_audit import (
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


def test_restore_from_alternate_without_modifying_source(tmp_path: Path):
    root = ensure_layout(tmp_path / "obs")
    raw = b'{"phase":"8.20","restore":true}'
    sha = hashlib.sha256(raw).hexdigest()
    src = root / "alternate_sources" / "raw.bin"
    src.parent.mkdir(parents=True, exist_ok=True)
    src.write_bytes(raw)
    before = src.read_bytes()

    assert probe_blob_recovery(root, sha)["status"] == "RECOVERABLE_FROM_ALTERNATE"
    rem = restore_cas_blob_from_alternate(root, sha)
    assert rem["status"] == "RESTORED_FROM_ALTERNATE"
    assert rem["source_modified"] is False
    assert src.read_bytes() == before
    assert probe_blob_recovery(root, sha)["status"] == "PRESENT"


def test_missing_blob_preserved_when_not_recoverable(tmp_path: Path):
    root = ensure_layout(tmp_path / "obs")
    sha = "c" * 64
    rem = restore_cas_blob_from_alternate(root, sha)
    assert rem["status"] == "MISSING_PRESERVED"
    assert rem["recoverable"] is False
    assert probe_blob_recovery(root, sha)["status"] == "NOT_RECOVERABLE"


def test_projected_receipt_never_write_proof():
    cls = classify_cas_receipt(
        {"ok": True, "observation_id": "o", "artifact_sha256": "a" * 64, "projected": True}
    )
    assert cls["write_proof"] is False
    assert cls["projected"] is True


def test_remediation_retains_orphans_and_links(tmp_path: Path):
    ASSESSMENT_STORE.clear()
    AUTO_STORE.clear()
    root = ensure_layout(tmp_path / "obs")
    rec = ASSESSMENT_STORE.create(
        objective="p820",
        operator_id="op",
        mode="DRY_RUN",
        obs_root=root,
    )
    raw = b'{"p820":1}'
    sha = hashlib.sha256(raw).hexdigest()
    alt = root / "recovery_sources" / "x.bin"
    alt.parent.mkdir(parents=True, exist_ok=True)
    alt.write_bytes(raw)

    rec.findings.append(
        AssessmentFinding(
            finding_id="find_1",
            assessment_id=rec.assessment_id,
            title="t",
            tool_id="echo_probe",
            verification_state=VerificationState.CANDIDATE.value,
            observation_ids=["obs_1"],
            artifact_sha256s=[sha],
            execution_ids=["e1"],
            is_simulation=True,
            independent_sources=1,
            system_prediction="POSITIVE",
        )
    )
    rec.append_activity(
        "pipeline.observation_capture",
        summary="link",
        payload={"observation_id": "obs_1", "execution_id": "e1"},
    )
    rec.cas_receipts.append(
        {"ok": True, "observation_id": "obs_1", "artifact_sha256": sha, "projected": True}
    )
    rec.cas_receipts.append(
        {"ok": True, "observation_id": "obs_orphan", "artifact_sha256": "d" * 64}
    )

    pack = remediate_assessment_evidence_gaps(rec, out_dir=tmp_path / "out")
    assert pack["n_restored"] >= 1
    assert pack["orphan_receipts_retained"] is True
    assert pack["n_orphan_receipts"] >= 1
    assert all(not o.get("deleted") for o in pack["orphan_receipts"])
    assert all(row.get("fabricated") is False for row in pack["replay_linkage"])
    assert (tmp_path / "out" / "REMEDIATION_REPORT.json").is_file()
