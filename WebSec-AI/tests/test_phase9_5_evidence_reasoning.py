"""Phase 9.5 — FROZEN evidence reasoning (no GPU by default)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from research.phase8_agent_v1.evidence_reasoning import (
    DEFAULT_P94,
    FrozenEvidenceReasoningAdapter,
    build_evidence_context_pack,
    offline_evidence_analysis,
    run_evidence_reasoning_pipeline,
    validate_analysis,
)
from research.phase8_agent_v1.live_evidence_pipeline import verify_cas_artifact
from research.practical.task_6_23.paths import EXPECTED_ADAPTER_SHA256


@pytest.fixture(autouse=True)
def _gates_closed(monkeypatch):
    for k in (
        "WEBSEC_MILESTONE_B_INFER",
        "WEBSEC_MILESTONE_A_LIVE",
        "WEBSEC_CC_ALLOW_LIVE_SCAN",
        "WEBSEC_CC_ALLOW_LIVE_INFER",
    ):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("WEBSEC_SKIP_ADAPTER_HASH", "1")


@pytest.mark.skipif(not (DEFAULT_P94 / "NORMALIZED_FINDINGS.json").is_file(), reason="9.4 artifacts missing")
def test_context_packs_and_cas_before_reasoning(tmp_path: Path):
    findings = json.loads((DEFAULT_P94 / "NORMALIZED_FINDINGS.json").read_text(encoding="utf-8"))[
        "findings"
    ]
    assert len(findings) == 25
    f0 = findings[0]
    from research.phase8_agent_v1.evidence_reasoning import PILOT_OBS

    cas = verify_cas_artifact(PILOT_OBS, f0["raw_evidence_reference"])
    assert cas["ok"] is True
    pack = build_evidence_context_pack(f0, cas_check=cas)
    assert pack["cas_verified"] is True
    assert pack["evidence_ids"]["observation_id"] == f0["observation_reference"]
    assert pack["evidence_ids"]["artifact_sha256"] == f0["raw_evidence_reference"]
    assert pack["instructions"]["must_not_mark_confirmed"] is True


def test_validate_rejects_confirmed_and_invented_cve():
    pack = {
        "finding_id": "ufind_x",
        "evidence_ids": {
            "finding_id": "ufind_x",
            "observation_id": "obs_1",
            "artifact_sha256": "abc",
            "execution_id": "exec_1",
            "scanner_alert_id": "sid",
        },
        "finding_snapshot": {"title": "t"},
        "cas_verified": True,
    }
    bad = offline_evidence_analysis(pack)
    bad["human_confirmed"] = True
    bad["evidence_summary"] += " See CVE-2099-99999 for details."
    v = validate_analysis(bad, pack=pack)
    assert v["ok"] is False
    assert any("forbidden_confirmation" in r or "unsupported_cve" in r for r in v["reasons"])


def test_validate_accepts_offline_analysis():
    pack = {
        "finding_id": "ufind_y",
        "cas_verified": True,
        "evidence_ids": {
            "finding_id": "ufind_y",
            "observation_id": "obs_y",
            "artifact_sha256": "sha_y",
            "execution_id": "exec_y",
            "scanner_alert_id": "sid_y",
        },
        "finding_snapshot": {
            "title": "Missing header",
            "tool_id": "zap_passive_or_active",
            "target": "http://127.0.0.1:3000",
            "detection_type": "web_alert",
            "severity": "low",
        },
    }
    offline = offline_evidence_analysis(pack)
    v = validate_analysis(offline, pack=pack)
    assert v["ok"] is True
    assert v["normalized"]["human_confirmed"] is False
    assert v["normalized"]["scanner_reported_status"] == "SCANNER_REPORTED"


def test_injected_model_analysis_and_pipeline_no_gpu(tmp_path: Path):
    if not (DEFAULT_P94 / "NORMALIZED_FINDINGS.json").is_file():
        pytest.skip("9.4 artifacts missing")
    findings = json.loads((DEFAULT_P94 / "NORMALIZED_FINDINGS.json").read_text(encoding="utf-8"))[
        "findings"
    ][:2]
    injected = {}
    for f in findings:
        from research.phase8_agent_v1.evidence_reasoning import PILOT_OBS

        cas = verify_cas_artifact(PILOT_OBS, f["raw_evidence_reference"])
        pack = build_evidence_context_pack(f, cas_check=cas)
        ids = pack["evidence_ids"]
        injected[f["finding_id"]] = json.dumps(
            {
                "finding_id": f["finding_id"],
                "evidence_summary": f"Evidence {ids['observation_id']} / {ids['artifact_sha256']}",
                "technical_interpretation": "Scanner-reported condition; not confirmed.",
                "evidence_sufficiency": "PARTIAL",
                "severity_rationale": "Retains scanner severity as signal only.",
                "potential_impact": "Unconfirmed potential exposure.",
                "remediation_recommendation": "Human review linked CAS artifact.",
                "confidence": "medium",
                "limitations": ["Injected test response", "Not confirmed"],
                "evidence_refs": {
                    "finding_id": ids["finding_id"],
                    "observation_id": ids["observation_id"],
                    "artifact_sha256": ids["artifact_sha256"],
                    "execution_id": ids["execution_id"],
                },
                "human_confirmed": False,
            }
        )

    out = tmp_path / "p95"
    pack = run_evidence_reasoning_pipeline(
        phase94_dir=DEFAULT_P94,
        out_dir=out,
        enable_inference=False,
        injected_responses=injected,
        max_findings=2,
    )
    assert pack["ok"] is True
    assert pack["gpu_inference_executed"] is False
    assert pack["awaiting_explicit_gpu_approval"] is True
    assert pack["honesty"]["any_finding_confirmed"] is False
    analyses = json.loads((out / "MODEL_ANALYSES.json").read_text(encoding="utf-8"))
    assert len(analyses) == 2
    # First two used injected MODEL_ANALYSIS
    assert analyses[0]["attribution"] == "MODEL_ANALYSIS"
    assert analyses[0]["analysis"]["human_confirmed"] is False
    assert (out / "EVIDENCE_CONTEXT_PACKS.json").is_file()
    assert (out / "ANALYSIS_SCHEMA.json").is_file()
    assert (out / "AI_EVIDENCE_REPORT.json").is_file()
    assert os.environ.get("WEBSEC_MILESTONE_B_INFER") in (None, "", "0", "false")


def test_adapter_identity_without_gpu():
    ad = FrozenEvidenceReasoningAdapter(enable_inference=False)
    ident = ad.verify_adapter_identity()
    assert ident["ok"] is True
    assert ident["adapter_sha256"] == EXPECTED_ADAPTER_SHA256
    assert ident["gpu_weights_loaded"] is False
    assert ad.enable_inference is False
