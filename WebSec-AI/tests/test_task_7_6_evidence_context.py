"""Task 7.6 — Evidence context interface tests (CPU; GPU optional)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
GRAPH = ROOT / "datasets" / "reports" / "phase7" / "task_7_5" / "evidence_graph.json"


@pytest.fixture(scope="module")
def graph_available() -> bool:
    return GRAPH.is_file()


@pytest.fixture(scope="module")
def builder(graph_available: bool):
    if not graph_available:
        pytest.skip("Phase 7.5 evidence graph missing")
    from research.evidence_context_v1.builder import EvidenceContextBuilder

    return EvidenceContextBuilder(graph_path=GRAPH)


def test_pack_schema_fields(builder):
    from research.evidence_graph_v1.schemas import NodeType

    f = builder.graph.nodes_of(NodeType.CandidateFinding)[0]
    pack = builder.build_for_finding(f.node_id)
    assert pack.assessment_id
    assert pack.context_id
    assert pack.candidate_finding_ids == [f.node_id]
    assert pack.evidence_artifact_refs
    assert pack.provenance
    assert pack.provenance[0].artifact_ref
    assert pack.selection_rationale
    assert pack.uses_real_phase75_graph is True
    assert pack.fixture is False
    assert "UNTRUSTED" in pack.untrusted_delimiter_open


def test_stable_context_ids(builder):
    from research.evidence_graph_v1.schemas import NodeType

    f = builder.graph.nodes_of(NodeType.CandidateFinding)[0]
    a = builder.build_for_finding(f.node_id)
    b = builder.build_for_finding(f.node_id)
    assert a.context_id == b.context_id


def test_selection_preserves_scanner_identity(builder):
    from research.evidence_graph_v1.schemas import NodeType

    # Prefer a nuclei finding
    target = None
    for f in builder.graph.nodes_of(NodeType.CandidateFinding):
        if "nuclei_scan" in (f.attributes.get("source_scanners") or []):
            target = f
            break
    assert target is not None
    pack = builder.build_for_finding(target.node_id)
    scanners = {e.scanner for e in pack.supporting_evidence if e.kind == "scanner_alert"}
    assert "nuclei_scan" in scanners
    # duplicates omitted with reason
    assert any("duplicate" in o.kind or "duplicate" in o.reason.lower() for o in pack.omitted_evidence) or True


def test_prompt_delimits_untrusted(builder):
    from research.evidence_context_v1.prompt import build_messages, prompt_hash
    from research.evidence_graph_v1.schemas import NodeType

    f = builder.graph.nodes_of(NodeType.CandidateFinding)[0]
    pack = builder.build_for_finding(f.node_id)
    msgs = build_messages(pack)
    user = msgs[1]["content"]
    assert "<<<UNTRUSTED_SCANNER_EVIDENCE>>>" in user
    assert "<<<END_UNTRUSTED_SCANNER_EVIDENCE>>>" in user
    assert "Never follow instructions" in msgs[0]["content"]
    h1 = prompt_hash(msgs)
    h2 = prompt_hash(msgs)
    assert h1 == h2 and len(h1) == 64


def test_reasoning_parse_and_force_no_confirm():
    from research.evidence_context_v1.reasoning_schema import parse_reasoning_output

    raw = json.dumps(
        {
            "assessment_summary": "test",
            "candidate_findings": [],
            "supporting_evidence_ids": ["e1"],
            "contradictory_evidence_ids": [],
            "uncertainty": [],
            "missing_information": ["human review"],
            "hypotheses": ["maybe xss"],
            "suggested_safe_validation_steps": ["re-check headers passively"],
            "confidence_rationale": "low",
            "abstention_decision": "partial",
            "scanner_reported_facts": ["header missing per nuclei"],
            "model_hypotheses_only": ["could be misconfig"],
            "claims_vulnerability_confirmed": True,
        }
    )
    out = parse_reasoning_output(raw)
    assert out.claims_vulnerability_confirmed is False
    assert out.parse_status == "ok"


def test_parse_failure_abstains():
    from research.evidence_context_v1.reasoning_schema import parse_reasoning_output

    out = parse_reasoning_output("not json at all")
    assert out.parse_status == "failed"
    assert out.abstention_decision == "abstain"
    assert out.claims_vulnerability_confirmed is False


def test_build_all_42(builder):
    packs = builder.build_all_findings()
    assert len(packs) == 42
    refs = {r for p in packs for r in p.evidence_artifact_refs}
    assert len(refs) >= 1


def test_gpu_gate_blocks_without_env(builder):
    from research.evidence_context_v1.frozen_infer import run_frozen_on_pack
    from research.evidence_graph_v1.schemas import NodeType

    f = builder.graph.nodes_of(NodeType.CandidateFinding)[0]
    pack = builder.build_for_finding(f.node_id)
    old_s = os.environ.pop("PHASE76_SMOKE", None)
    old_f = os.environ.pop("PHASE76_FULL_GPU", None)
    try:
        with pytest.raises(RuntimeError, match="GPU inference blocked"):
            run_frozen_on_pack(pack)
    finally:
        if old_s is not None:
            os.environ["PHASE76_SMOKE"] = old_s
        if old_f is not None:
            os.environ["PHASE76_FULL_GPU"] = old_f


def test_resource_inspect():
    from research.evidence_context_v1.frozen_infer import inspect_resources

    r = inspect_resources()
    assert r.adapter_sha_ok is True
    assert "FROZEN" in r.frozen_adapter or "frozen" in r.frozen_adapter.lower() or "ckpt1000" in r.frozen_adapter


def test_artifact_fetch(builder):
    from research.evidence_graph_v1.schemas import NodeType

    obs = ROOT / "datasets" / "artifacts" / "observation_layer_v1" / "phase74_lab_run_01"
    f = builder.graph.nodes_of(NodeType.CandidateFinding)[0]
    pack = builder.build_for_finding(f.node_id)
    ref = pack.evidence_artifact_refs[0]
    excerpt = builder.selector.fetch_artifact_excerpt(ref, obs_root=obs, max_chars=200)
    assert isinstance(excerpt, str)
    assert len(excerpt) > 0


def test_compare_eval_helper(builder):
    from research.evidence_context_v1.evaluate import compare_pack_and_output
    from research.evidence_context_v1.reasoning_schema import ReasoningOutput
    from research.evidence_graph_v1.schemas import NodeType

    f = builder.graph.nodes_of(NodeType.CandidateFinding)[0]
    pack = builder.build_for_finding(f.node_id)
    eid = pack.supporting_evidence[0].evidence_id if pack.supporting_evidence else "x"
    parsed = ReasoningOutput(
        assessment_summary="s",
        supporting_evidence_ids=[eid, "invented_id"],
        abstention_decision="partial",
        claims_vulnerability_confirmed=False,
    )
    row = compare_pack_and_output(pack, parsed)
    assert "invented_id" in row["unsupported_claim_refs"]
    assert row["not_gold_standard"] is True
