"""Phase 9.4 — Live evidence pipeline (no scanners / GPU / LIVE)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from research.phase8_agent_v1.live_evidence_pipeline import (
    DEFAULT_PILOT_DIR,
    deduplicate_findings,
    run_live_evidence_pipeline,
    verify_cas_artifact,
)


@pytest.fixture(autouse=True)
def _gates_closed(monkeypatch):
    for k in (
        "WEBSEC_MILESTONE_A_LIVE",
        "WEBSEC_CC_ALLOW_LIVE_SCAN",
        "WEBSEC_MILESTONE_B_INFER",
    ):
        monkeypatch.delenv(k, raising=False)


@pytest.mark.skipif(not DEFAULT_PILOT_DIR.is_dir(), reason="phase9.3 pilot artifacts missing")
def test_cas_hash_verification_and_pipeline(tmp_path: Path):
    import json

    assert (DEFAULT_PILOT_DIR / "EXECUTIONS.json").is_file()
    cas = None
    rows = json.loads((DEFAULT_PILOT_DIR / "CAS_INTEGRITY.json").read_text(encoding="utf-8"))
    assert rows
    for r in rows:
        if r.get("cas_persisted") and r.get("artifact_sha256"):
            v = verify_cas_artifact(DEFAULT_PILOT_DIR / "obs", r["artifact_sha256"])
            assert v["ok"] is True
            assert v["computed_sha256"] == r["artifact_sha256"]
            cas = v
            break
    assert cas is not None

    out = tmp_path / "p94"
    pack = run_live_evidence_pipeline(pilot_dir=DEFAULT_PILOT_DIR, out_dir=out)
    assert pack["ok"] is True
    assert pack["cas_all_ok"] is True
    assert pack["normalized"]["n_findings"] >= 1
    assert pack["honesty"]["scanners_rerun"] is False
    assert pack["honesty"]["live_gates_opened"] is False
    assert pack["honesty"]["gpu_inference"] is False
    assert pack["honesty"]["any_finding_confirmed"] is False
    assert pack["verification"]["any_confirmed"] is False
    assert pack["verification"]["auto_human_confirmed"] is False

    for f in pack["normalized"]["findings"]:
        assert f.get("observation_reference")
        assert f.get("raw_evidence_reference")
        assert f.get("execution_id")
        assert f.get("scanner_reported_status") == "SCANNER_REPORTED"
        assert f.get("human_confirmed") is False
        assert f.get("tool_id") not in {"lynis_audit", "prowler_scan"}

    assert (out / "NORMALIZED_FINDINGS.json").is_file()
    assert (out / "DEDUPLICATION.json").is_file()
    assert (out / "CAS_INTEGRITY.json").is_file()
    assert (out / "EVIDENCE_GRAPH.json").is_file()
    assert (out / "BLINDED_HUMAN_REVIEW_QUEUE.json").is_file()
    assert (out / "SECURITY_REPORT.json").is_file()
    assert (out / "CC_EVENT_STREAM.json").is_file()

    report = json.loads((out / "SECURITY_REPORT.json").read_text(encoding="utf-8"))
    assert report["1_executive_summary"]["confirmed_vulnerabilities"] == 0
    assert report["8_verification_status"]["auto_human_confirmed"] is False

    blinded = json.loads((out / "BLINDED_HUMAN_REVIEW_QUEUE.json").read_text(encoding="utf-8"))
    assert blinded["n_cases"] >= 1
    for case in blinded["cases"]:
        assert "system_prediction" not in case
        assert case.get("human_confirmed") is False
        assert case.get("evidence_refs", {}).get("artifact_sha256")

    assert os.environ.get("WEBSEC_MILESTONE_A_LIVE") in (None, "", "0", "false")


def test_dedup_keeps_distinct_matchers():
    base = {
        "tool_id": "nuclei_scan",
        "title": "same",
        "endpoint": "http://127.0.0.1:3000/",
        "finding_id": "a",
    }
    f1 = {**base, "finding_id": "a", "scanner_alert_id": "n:1", "template_id": "t1", "matcher_name": "m1"}
    f2 = {**base, "finding_id": "b", "scanner_alert_id": "n:2", "template_id": "t1", "matcher_name": "m2"}
    f3 = {**base, "finding_id": "c", "scanner_alert_id": "n:1", "template_id": "t1", "matcher_name": "m1"}
    d = deduplicate_findings([f1, f2, f3])
    assert d["n_kept"] == 2
    assert d["n_duplicates"] == 1
    assert d["duplicates"][0]["duplicate_of"] == "a"
