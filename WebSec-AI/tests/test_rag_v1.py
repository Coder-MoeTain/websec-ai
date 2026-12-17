"""Unit and integration tests for RAG + Evidence Verification V1."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "rag_cyber_kb_v1"


@pytest.fixture(scope="module")
def retriever():
    from research.rag.retrieve import CyberRetriever

    assert (FIXTURE / "documents.jsonl").exists()
    assert (FIXTURE / "tfidf.pkl").exists()
    return CyberRetriever(FIXTURE)


def test_exact_cve_lookup(retriever):
    hits = retriever.retrieve("Explain CVE-2020-0004", top_k=5)
    assert hits
    assert hits[0]["match"] == "exact_id"
    assert hits[0]["labels"]["cve_id"] == "CVE-2020-0004"
    assert "CWE-862" in hits[0]["labels"]["cwe_ids"]


def test_exact_cwe_prefers_cwe_source(retriever):
    hits = retriever.retrieve("Lookup CWE-89", top_k=5)
    assert hits
    assert hits[0]["source"] == "cwe"
    assert hits[0]["labels"]["cwe_id"] == "CWE-89"


def test_exact_attack_lookup(retriever):
    hits = retriever.retrieve("What is T1055.011?", top_k=3)
    assert any(h.get("match") == "exact_id" and "T1055.011" in (h.get("ids") or []) for h in hits)


def test_exact_owasp_lookup(retriever):
    hits = retriever.retrieve("Label BenchmarkTest00006", top_k=3)
    assert hits[0]["source"] == "owasp_benchmark"
    assert hits[0]["labels"]["category"] == "sqli"


def test_exact_unsw_lookup(retriever):
    hits = retriever.retrieve(
        "Interpret this UNSW-NB15 training flow (id=56630) for network security triage.",
        top_k=3,
    )
    assert any(h.get("source") == "unsw_nb15" for h in hits)
    unsw = next(h for h in hits if h.get("source") == "unsw_nb15")
    assert unsw["labels"]["attack_cat"] == "Backdoor"
    assert unsw["match"] == "unsw_id"


def test_unsupported_identifier(retriever):
    hits = retriever.retrieve("Explain CVE-1999-99999", top_k=5, require_exact_ids=True)
    assert hits == []


def test_metadata_source_filter(retriever):
    hits = retriever.retrieve("CWE-89 SQL injection", top_k=5, sources=["cwe"])
    assert hits
    assert all(h["source"] == "cwe" for h in hits)


def test_verify_supported_and_hallucinated(retriever):
    from research.rag.verify import verify_completion

    docs = retriever.retrieve("CVE-2020-0004", top_k=3)
    good = verify_completion("CVE-2020-0004 maps to CWE-862.", docs)
    bad = verify_completion("CVE-2020-0004 maps to CWE-79 and T9999.", docs)
    assert good["overall"] in {"verified", "partial"}
    assert bad["overall"] in {"contradicted", "unsupported", "partial"}
    assert any(c["status"] == "contradicted" for c in bad["checks"]) or any(
        c["status"] == "unsupported" for c in bad["checks"]
    )


def test_conflicting_evidence_detection(retriever):
    from research.rag.verify import verify_completion

    docs = retriever.retrieve("BenchmarkTest00006", top_k=1)
    assert docs
    conflict = json.loads(json.dumps(docs[0]))
    conflict["doc_id"] = conflict["doc_id"] + "::conflict"
    conflict["labels"]["category"] = "xss"
    conflict["source_ref"]["source_record_id"] = "BenchmarkTest00006-conflict"
    result = verify_completion("BenchmarkTest00006 is sqli", docs + [conflict])
    assert result["overall"] == "conflicting_evidence"


def test_pipeline_structured_schema(retriever):
    from research.rag.pipeline import run_rag
    from research.rag.schemas import RagResponse

    response = run_rag("What CWE is associated with CVE-2020-0004?", retriever=retriever, generate=False)
    assert isinstance(response, RagResponse)
    payload = response.model_dump_json_safe()
    for key in (
        "answer",
        "evidence",
        "source_references",
        "verification_status",
        "confidence_basis",
        "uncertainty",
        "retrieval_metadata",
    ):
        assert key in payload
    assert payload["evidence"]
    assert payload["evidence"][0]["source"] == "nvd_cve"
    assert payload["retrieval_metadata"]["read_only"] is True


def test_insufficient_evidence_answer(retriever):
    from research.rag.pipeline import run_rag

    response = run_rag("Explain CVE-1999-99999", retriever=retriever, generate=False)
    assert response.verification_status.value in {"insufficient_evidence", "unsupported", "no_claims"}
    assert "Insufficient evidence" in response.answer or response.evidence == []


def test_api_rag_routes(monkeypatch):
    monkeypatch.setenv("WEBSEC_OPEN_ACCESS", "1")
    monkeypatch.setenv("WEBSEC_RAG_INDEX", str(FIXTURE))
    monkeypatch.setenv("WEBSEC_RAG_LLM", "0")
    monkeypatch.setenv("WEBSEC_RAG_RATE_LIMIT", "1000")
    # Clear cached retriever
    from src.web import rag_api

    rag_api._retriever.cache_clear()

    from src.web.app import create_app

    client = TestClient(create_app())
    status = client.get("/api/rag/status")
    assert status.status_code == 200
    assert status.json()["ok"] is True

    retrieved = client.post("/api/rag/retrieve", json={"query": "CVE-2020-0004", "top_k": 3})
    assert retrieved.status_code == 200
    body = retrieved.json()
    assert body["n_hits"] >= 1
    assert body["evidence"][0]["source_reference"]["dataset"] == "nvd_cve"

    queried = client.post("/api/rag/query", json={"query": "CVE-2020-0004", "generate": False})
    assert queried.status_code == 200
    qbody = queried.json()
    assert "verification_status" in qbody
    assert "confidence_basis" in qbody

    blocked = client.post("/api/rag/query", json={"query": "CVE-2020-0004", "generate": True})
    assert blocked.status_code == 400
    assert blocked.json()["detail"]["error"] == "llm_disabled"
