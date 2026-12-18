"""Task 7.5 — Evidence Graph unit + real Phase 7.4 integration tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PHASE74_REPORT = ROOT / "datasets" / "reports" / "phase7" / "real_scanner_lab_run_01"
PHASE74_OBS = ROOT / "datasets" / "artifacts" / "observation_layer_v1" / "phase74_lab_run_01"
POST_AUDIT = ROOT / "datasets" / "reports" / "phase7" / "task_7_4_post_audit"


@pytest.fixture(scope="module")
def phase74_available() -> bool:
    return (PHASE74_REPORT / "execution_records.json").is_file() and PHASE74_OBS.is_dir()


@pytest.fixture(scope="module")
def built_graph(phase74_available: bool):
    if not phase74_available:
        pytest.skip("Phase 7.4 real artifacts not present")
    from research.evidence_graph_v1.builder import build_phase74_graph

    g, analysis = build_phase74_graph(
        report_dir=PHASE74_REPORT,
        obs_root=PHASE74_OBS,
        post_audit_dir=POST_AUDIT,
    )
    return g, analysis


def test_stable_ids_deterministic():
    from research.evidence_graph_v1.ids import stable_id

    a = stable_id("asset", "127.0.0.1", 3000)
    b = stable_id("asset", "127.0.0.1", 3000)
    c = stable_id("asset", "127.0.0.1", 3001)
    assert a == b
    assert a != c


def test_nuclei_identity_fixture_not_assumed_five_only():
    """Unit fixture: distinct matchers stay separate; exact lines duplicate."""
    from research.evidence_graph_v1.identity import parse_nuclei_alerts, nuclei_summary

    # FIXTURE (synthetic JSONL lines) — clearly classified
    line_a = json.dumps(
        {
            "template-id": "http-missing-security-headers",
            "matcher-name": "content-security-policy",
            "matched-at": "http://127.0.0.1:3000",
            "info": {"name": "HTTP Missing Security Headers", "severity": "info"},
        }
    )
    line_b = json.dumps(
        {
            "template-id": "http-missing-security-headers",
            "matcher-name": "strict-transport-security",
            "matched-at": "http://127.0.0.1:3000",
            "info": {"name": "HTTP Missing Security Headers", "severity": "info"},
        }
    )
    # exact duplicate of line_a
    text = "\n".join([line_a, line_b, line_a])
    alerts, decisions = parse_nuclei_alerts(text)
    summary = nuclei_summary(alerts, decisions)
    assert summary["envelope_alert_lines"] == 3
    assert summary["unique_exact_lines"] == 2
    assert summary["unique_finding_identities"] == 2  # two matchers, not one template
    assert any(d.kind == "exact_duplicate" for d in decisions)
    assert any(d.kind == "keep_separate" for d in decisions)


def test_graph_relationship_integrity_empty():
    from research.evidence_graph_v1.graph import EvidenceGraph
    from research.evidence_graph_v1.schemas import GraphNode, NodeType, RelType, ProvenanceBlock

    g = EvidenceGraph()
    g.upsert_node(GraphNode(node_id="n1", node_type=NodeType.Asset, attributes={"asset_key": "x"}))
    g.upsert_node(GraphNode(node_id="n2", node_type=NodeType.Service, attributes={}))
    g.add_edge(RelType.OBSERVED_ON, "n2", "n1")
    assert g.validate_integrity() == []
    with pytest.raises(KeyError):
        g.add_edge(RelType.RELATED_TO, "n1", "missing")


def test_finding_requires_provenance_anchor():
    from research.evidence_graph_v1.graph import EvidenceGraph
    from research.evidence_graph_v1.schemas import GraphNode, NodeType, ProvenanceBlock

    g = EvidenceGraph()
    g.upsert_node(
        GraphNode(
            node_id="f1",
            node_type=NodeType.CandidateFinding,
            attributes={"title": "x"},
            provenance=ProvenanceBlock(),  # empty — should fail integrity
        )
    )
    errs = g.validate_integrity()
    assert any("finding_missing_artifact" in e for e in errs)


def test_contradiction_and_insufficient_representable():
    from research.evidence_graph_v1.graph import EvidenceGraph
    from research.evidence_graph_v1.schemas import GraphNode, NodeType, ProvenanceBlock, RelType

    g = EvidenceGraph()
    prov = ProvenanceBlock(artifact_ref="cas:sha256:" + "a" * 64, artifact_sha256="a" * 64, observation_id="obs_x")
    g.upsert_node(GraphNode(node_id="f1", node_type=NodeType.CandidateFinding, attributes={"verification_status": "insufficient_evidence"}, provenance=prov))
    g.upsert_node(GraphNode(node_id="f2", node_type=NodeType.CandidateFinding, attributes={"verification_status": "scanner_reported"}, provenance=prov))
    g.upsert_node(GraphNode(node_id="a1", node_type=NodeType.ScannerAlert, attributes={}, provenance=prov))
    g.add_edge(RelType.SUPPORTED_BY, "f1", "a1")
    g.add_edge(RelType.SUPPORTED_BY, "f2", "a1")
    g.add_edge(RelType.CONTRADICTED_BY, "f2", "f1", attributes={"note": "example contradiction edge"})
    assert g.edges_of(RelType.CONTRADICTED_BY)
    assert g.get_node("f1").attributes["verification_status"] == "insufficient_evidence"


def test_missing_artifact_raises(phase74_available: bool, tmp_path: Path):
    if not phase74_available:
        pytest.skip("Phase 7.4 real artifacts not present")
    from research.evidence_graph_v1.builder import build_phase74_graph

    bad = tmp_path / "empty_obs"
    (bad / "cas").mkdir(parents=True)
    with pytest.raises(FileNotFoundError):
        build_phase74_graph(report_dir=PHASE74_REPORT, obs_root=bad, post_audit_dir=POST_AUDIT)


def test_phase74_integration_counts(built_graph):
    g, analysis = built_graph
    assert analysis["real_tool_executions"] == 4
    assert g.meta.get("uses_real_phase74_artifacts") is True
    assert g.meta.get("fixture") is False
    # All original nuclei envelope alerts preserved
    nuclei_alerts = [n for n in g.nodes_of(__import__("research.evidence_graph_v1.schemas", fromlist=["NodeType"]).NodeType.ScannerAlert) if n.attributes.get("scanner") == "nuclei_scan"]
    assert len(nuclei_alerts) == 28
    nuc = analysis["nuclei"]
    assert nuc["envelope_alert_lines"] == 28
    assert nuc["unique_exact_lines"] == 14
    assert nuc["unique_finding_identities"] == 14
    assert nuc["unique_templates"] == 5
    # Candidate findings for nuclei = 14 (not 5, not 28)
    from research.evidence_graph_v1.schemas import NodeType

    nuclei_findings = [f for f in g.nodes_of(NodeType.CandidateFinding) if "nuclei_scan" in (f.attributes.get("source_scanners") or [])]
    assert len(nuclei_findings) == 14
    assert g.validate_integrity() == []


def test_phase74_provenance_complete(built_graph):
    g, _ = built_graph
    from research.evidence_graph_v1.schemas import NodeType

    for f in g.nodes_of(NodeType.CandidateFinding):
        assert f.provenance.artifact_ref
        assert f.provenance.artifact_sha256
        assert f.provenance.observation_id
        assert f.provenance.normalization_version
        assert f.provenance.graph_created_at
        assert f.provenance.evidence_fingerprint


def test_phase74_duplicate_edges_explainable(built_graph):
    g, analysis = built_graph
    from research.evidence_graph_v1.query import EvidenceGraphQuery
    from research.evidence_graph_v1.schemas import RelType

    dups = EvidenceGraphQuery(g).duplicate_relationships()
    assert len(dups) == 14  # 28 lines -> 14 exact dups
    assert all(d.get("justification") for d in dups)
    assert len(g.edges_of(RelType.DUPLICATE_OF)) == 14
    assert any(m["kind"] == "keep_separate" for m in analysis["merge_decisions"])


def test_phase74_query_evidence_path(built_graph):
    g, _ = built_graph
    from research.evidence_graph_v1.query import EvidenceGraphQuery
    from research.evidence_graph_v1.schemas import NodeType

    q = EvidenceGraphQuery(g)
    f = g.nodes_of(NodeType.CandidateFinding)[0]
    path = q.evidence_path(f.node_id)
    assert path["complete"] is True
    kinds = {s["kind"] for s in path["steps"]}
    assert "CandidateFinding" in kinds
    assert "EvidenceArtifact" in kinds or path["artifact_ref"]
    assert q.evidence_for_finding(f.node_id)["supported_by"]
    assert q.findings_by_asset("127.0.0.1:3000")
    assert q.findings_by_scanner("zap_passive_or_active")


def test_phase74_no_auto_confirmed(built_graph):
    g, _ = built_graph
    from research.evidence_graph_v1.schemas import NodeType

    for f in g.nodes_of(NodeType.CandidateFinding):
        assert f.attributes.get("verification_status") not in {"human_confirmed", "evidence_supported"}


def test_graph_roundtrip(built_graph, tmp_path: Path):
    g, _ = built_graph
    path = tmp_path / "g.json"
    g.save(path)
    from research.evidence_graph_v1.graph import EvidenceGraph

    g2 = EvidenceGraph.load(path)
    assert len(g2.nodes) == len(g.nodes)
    assert len(g2.edges) == len(g.edges)
    assert g2.validate_integrity() == []
