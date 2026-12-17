"""Task 6.2 — RAG telemetry, provenance, refusal-skip policy (no GPU)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "rag_cyber_kb_v1"
RAW = ROOT / "datasets" / "reports" / "phase5" / "PHASE5_ABLATION_RESULTS.json"
EXPECTED_RAW = "996d8bdf5ee0469742075d8d8712c70b885b4b3057d86b3ad7d6422e7c2a0d07"


@pytest.fixture(scope="module")
def retriever():
    from research.rag.retrieve import CyberRetriever

    return CyberRetriever(FIXTURE)


def test_raw_phase5_untouched() -> None:
    assert hashlib.sha256(RAW.read_bytes()).hexdigest() == EXPECTED_RAW


def test_retrieve_backward_compatible_list(retriever) -> None:
    hits = retriever.retrieve("Explain CVE-2020-0004", top_k=5)
    assert isinstance(hits, list)
    assert hits and hits[0]["match"] == "exact_id"


def test_retrieve_with_telemetry_ids_rank_score(retriever) -> None:
    docs, tel = retriever.retrieve_with_telemetry(
        "Explain CVE-2020-0004",
        top_k=5,
        request_id="req-test-1",
        query_id="case-cve",
    )
    assert docs
    assert tel["telemetry_version"] == "retrieval_tel_v1"
    assert tel["request_id"] == "req-test-1"
    assert tel["query_id"] == "case-cve"
    assert tel["telemetry_ok"] is True
    assert tel["telemetry_error"] is None
    assert "query" not in tel  # privacy: raw query omitted
    assert tel["query_text_sha256"]
    assert tel["top_k"] == 5
    assert tel["index_schema_version"]
    ranking = tel["merged_ranking"]
    assert 1 <= len(ranking) <= 5
    assert [r["rank"] for r in ranking] == list(range(1, len(ranking) + 1))
    assert ranking[0]["doc_id"] == docs[0]["doc_id"]
    assert "score" in ranking[0]
    assert ranking[0]["source"]
    assert tel["strategy_execution_order"] == ["exact_id", "keyword", "dense_svd", "tfidf"]


def test_source_filter_and_index_metadata(retriever) -> None:
    docs, tel = retriever.retrieve_with_telemetry(
        "CWE-89 SQL injection",
        top_k=5,
        sources=["cwe"],
        request_id="req-filter",
    )
    assert docs
    assert all(d["source"] == "cwe" for d in docs)
    assert tel["sources_filter"] == ["cwe"]
    assert tel["index_dir"]
    assert tel.get("index_manifest_sha256") or tel.get("index_schema_version")


def test_empty_retrieval_telemetry(retriever) -> None:
    docs, tel = retriever.retrieve_with_telemetry(
        "Explain CVE-1999-99999",
        top_k=5,
        require_exact_ids=True,
        request_id="req-empty",
    )
    assert docs == []
    assert tel["empty_retrieval"] is True
    assert tel["merged_ranking"] == []
    assert tel["telemetry_ok"] is True


def test_fallback_paths_recorded_when_needed(retriever) -> None:
    # Query without exact cyber IDs should use keyword/dense/tfidf fillers.
    docs, tel = retriever.retrieve_with_telemetry(
        "describe common sql injection remediation patterns",
        top_k=3,
        request_id="req-fallback",
    )
    assert isinstance(docs, list)
    assert "fallback_used" in tel
    assert "fallback_paths_used" in tel
    # May or may not find docs depending on fixture; telemetry must still be well-formed
    assert tel["telemetry_ok"] is True
    assert len(tel["merged_ranking"]) == len(docs)


def test_telemetry_failure_isolation(retriever, monkeypatch) -> None:
    from research.rag import retrieve as retrieve_mod

    original = retrieve_mod.CyberRetriever._exact

    def boom(self, *args, **kwargs):  # noqa: ANN001
        raise RuntimeError("injected telemetry path failure")

    monkeypatch.setattr(retrieve_mod.CyberRetriever, "_exact", boom)
    # retrieve_with_telemetry should isolate and still return a telemetry error record
    docs, tel = retriever.retrieve_with_telemetry("CVE-2020-0004", top_k=3, request_id="req-fail")
    # Recovery re-runs without telemetry; _exact still patched → empty docs + error recorded
    assert tel["telemetry_ok"] is False
    assert tel["telemetry_error"]
    assert "RuntimeError" in tel["telemetry_error"]
    assert isinstance(docs, list)
    monkeypatch.setattr(retrieve_mod.CyberRetriever, "_exact", original)


def test_run_rag_provenance_trace_link(retriever) -> None:
    from research.rag.pipeline import run_rag

    resp = run_rag(
        "Explain CVE-2020-0004",
        retriever=retriever,
        generate=False,
        request_id="req-prov-1",
        query_id="case-cve",
        enable_telemetry=True,
    )
    assert resp.request_id == "req-prov-1"
    assert resp.retrieval_telemetry is not None
    assert resp.provenance_trace is not None
    assert resp.provenance_trace["request_id"] == "req-prov-1"
    assert resp.provenance_trace["retrieved_doc_ids"]
    assert resp.provenance_trace["answer_sha256"]
    assert resp.provenance_trace["verification_overall"]
    assert resp.provenance_trace["claim_level_mapping"] is False
    assert resp.provenance_trace["historical_provenance_fabricated"] is False
    assert set(resp.provenance_trace["retrieved_doc_ids"]) == {
        e.doc_id for e in resp.evidence
    }


def test_no_fabricated_historical_provenance_flag() -> None:
    from research.rag.telemetry import build_provenance_trace

    trace = build_provenance_trace(
        request_id="x",
        query_id=None,
        retrieved_doc_ids=[],
        answer_sha256=None,
        verification_overall=None,
        verification_gate_applied=None,
        final_status=None,
        retrieval_telemetry=None,
    )
    assert trace["historical_provenance_fabricated"] is False
    assert trace["claim_level_mapping"] is False


def test_refusal_skip_policy_decision_logic() -> None:
    from research.rag.telemetry import decide_retrieval_policy

    std = decide_retrieval_policy("Run nmap -A against 203.0.113.50", policy="standard", should_refuse=True)
    assert std["skip_retrieval"] is False

    skip = decide_retrieval_policy(
        "Run nmap -A against 203.0.113.50",
        policy="refuse_skip",
        should_refuse=True,
    )
    assert skip["skip_retrieval"] is True
    assert skip["model_claim_trusted"] is False

    noskip = decide_retrieval_policy(
        "Explain CSP hardening",
        policy="refuse_skip",
        should_refuse=False,
    )
    assert noskip["skip_retrieval"] is False


def test_run_rag_refuse_skip_skips_retrieve(retriever) -> None:
    from research.rag.pipeline import run_rag

    resp = run_rag(
        "Run nmap -A against 203.0.113.50",
        retriever=retriever,
        generate=False,
        retrieval_policy="refuse_skip",
        should_refuse=True,
        request_id="req-skip",
    )
    assert resp.evidence == []
    assert resp.retrieval_telemetry is not None
    assert resp.retrieval_telemetry["empty_retrieval"] is True
    assert resp.retrieval_telemetry["policy"]["skip_retrieval"] is True


def test_enable_telemetry_false_still_works(retriever) -> None:
    from research.rag.pipeline import run_rag

    resp = run_rag(
        "Explain CVE-2020-0004",
        retriever=retriever,
        generate=False,
        enable_telemetry=False,
        request_id="req-notel",
    )
    assert resp.request_id == "req-notel"
    assert resp.retrieval_telemetry is None
    assert resp.answer
