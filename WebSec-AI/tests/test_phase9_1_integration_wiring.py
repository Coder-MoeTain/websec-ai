"""Phase 9.1 — Full agent integration wiring (DRY_RUN)."""

from __future__ import annotations

import json
from pathlib import Path

from research.phase8_agent_v1.e2e_workflow import run_end_to_end_assessment


def test_dry_run_e2e_wiring_chain(tmp_path: Path):
    from research.autonomous_assessment_v1.evidence_integrity_audit import (
        probe_blob_recovery as probe,
    )

    pack = run_end_to_end_assessment(
        objective="phase9.1 wired assessment",
        operator_id="op91",
        out_dir=tmp_path / "e2e",
        dry_run=True,
        max_iterations=6,
    )
    wiring = pack["wiring"]
    ooda = pack["artifacts"]["orchestrator"]["ooda"]
    report = pack["artifacts"]["report"]
    cc = pack["artifacts"]["command_center_events"]
    reliability = pack["artifacts"]["reliability"]

    # 1) Typed proposals used in autonomous loop
    assert ooda.get("typed_proposals_used") is True
    assert pack["artifacts"]["orchestrator"]["n_proposals"] >= 2
    assert pack["artifacts"]["orchestrator"]["n_feedback"] >= 2

    # 2) Auth before execution
    assert ooda.get("authorization_before_execution") is True
    for e in ooda.get("executions") or []:
        assert e.get("authorization_enforced") is True
        assert e.get("authorization_id")

    # 3) CAS persistence + evidence refs in report
    assert wiring["cas_persisted_executions"] >= 1
    for e in ooda.get("executions") or []:
        assert e.get("cas_persisted") is True
        assert e.get("observation_id")
        assert e.get("artifact_sha256")
        if probe is not None:
            pr = probe(tmp_path / "e2e" / "obs", e["artifact_sha256"])
            assert pr.get("blob_present") is True

    evidence = report.get("7_evidence") or []
    assert evidence
    assert all(row.get("artifact_sha256") for row in evidence)
    claim_index = report.get("12_claim_evidence_index") or []
    assert claim_index
    assert any(
        (c.get("evidence_refs") or {}).get("artifact_sha256") for c in claim_index
    )

    # 4) Assessment store wired
    assert wiring["assessment_id"]
    assert wiring["n_assessment_activity"] >= 1
    assert wiring["n_assessment_findings"] >= 1
    assert pack["artifacts"]["assessment_status"]["assessment_id"] == wiring["assessment_id"]

    # 5) Checkpoint preserves identities
    assert reliability.get("preserves_execution_and_evidence_identity") is True
    ids = reliability.get("evidence_identities") or []
    assert len(ids) >= 1
    assert all(r.get("execution_id") and r.get("artifact_sha256") for r in ids)
    ckpt = json.loads((tmp_path / "e2e" / "checkpoint.json").read_text(encoding="utf-8"))
    assert ckpt["state"]["evidence_identities"]

    # 6) CC events from backend workflow
    assert cc.get("n_backend_originated", 0) >= 5
    backend_events = [e for e in cc["events"] if e.get("originated_from_backend_workflow")]
    assert backend_events
    assert any(e.get("event_type") == "tool.executed" for e in backend_events)
    assert any(e.get("event_type", "").startswith("proposal.") for e in backend_events)

    # 7) Canonical registry
    reg = pack["artifacts"]["orchestrator"]["registry"]
    assert reg.get("canonical_source") == "research.tool_registry_v1"
    assert pack["honesty"]["production_ready"] is False
    assert pack["honesty"]["live_scanners_executed"] is False
