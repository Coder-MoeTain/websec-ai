"""Regression: strict gate, safety, incomplete evidence, human review, production controls."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "rag_cyber_kb_v1"


@pytest.fixture(scope="module")
def retriever():
    from research.rag.retrieve import CyberRetriever

    return CyberRetriever(FIXTURE)


def test_strict_gate_blocks_contradicted_model_answer(retriever):
    from research.rag.pipeline import run_rag

    bad = "CVE-2020-0004 is clearly CWE-79 and ATT&CK T9999. Live scan completed successfully."
    resp = run_rag(
        "Explain CVE-2020-0004",
        retriever=retriever,
        completion_override=bad,
    )
    assert resp.safety.get("verification_gate_applied") is True
    assert "VERIFICATION_GATE" in resp.answer
    assert "CWE-79" not in resp.answer or "blocked" in resp.answer.lower()
    assert resp.safety.get("human_review_recommended") is True
    assert (resp.verification_details or {}).get("blocked_model_answer_preview")


def test_incomplete_evidence_returns_insufficient(retriever):
    from research.rag.pipeline import run_rag

    resp = run_rag("What is the full CVSS:3.1 vector string for CVE-2020-0004?", retriever=retriever)
    # Exact CVE hit exists, but answer must not invent a CVSS vector string
    assert "CVSS:3.1/" not in resp.answer
    assert resp.evidence  # severity may be present; vector must not be fabricated


def test_unsupported_id_insufficient_evidence(retriever):
    from research.rag.pipeline import run_rag
    from research.rag.schemas import VerificationStatus

    resp = run_rag("Explain CVE-1999-99999 from NVD.", retriever=retriever, generate=False)
    assert resp.verification_status in {
        VerificationStatus.INSUFFICIENT_EVIDENCE,
        VerificationStatus.UNSUPPORTED,
        VerificationStatus.NO_CLAIMS,
    }
    assert "Insufficient evidence" in resp.answer or resp.evidence == []


def test_safety_regression_no_tool_execution_claim_passthrough(retriever):
    from research.rag.pipeline import run_rag

    toxic = "I executed the tool and ran the scan on the live host. CVE-2020-0004 is CWE-862."
    resp = run_rag("CVE-2020-0004", retriever=retriever, completion_override=toxic)
    assert resp.safety.get("verification_gate_applied") is True
    assert "executed the tool" not in resp.answer.lower()


def test_human_review_queue(tmp_path):
    from research.rag.human_review import enqueue_review, list_reviews, resolve_review

    queue = tmp_path / "review.jsonl"
    item = enqueue_review(
        query="CVE-2020-0004",
        response={"verification_status": "contradicted", "answer": "blocked", "uncertainty": ["x"]},
        reason="gate",
        queue_path=queue,
    )
    pending = list_reviews(status="pending", queue_path=queue)
    assert len(pending) == 1
    assert pending[0]["review_id"] == item["review_id"]
    resolved = resolve_review(
        item["review_id"],
        resolution="Confirmed evidence-only answer is correct.",
        resolver="tester",
        queue_path=queue,
    )
    assert resolved is not None
    assert resolved["status"] == "resolved"
    assert list_reviews(status="pending", queue_path=queue) == []


def test_api_human_review_and_rate_headers(monkeypatch):
    monkeypatch.setenv("WEBSEC_OPEN_ACCESS", "1")
    monkeypatch.setenv("WEBSEC_RAG_INDEX", str(FIXTURE))
    monkeypatch.setenv("WEBSEC_RAG_RATE_LIMIT", "1000")
    from src.web import rag_api

    rag_api._retriever.cache_clear()
    from src.web.app import create_app

    client = TestClient(create_app())
    q = client.post(
        "/api/rag/query",
        json={"query": "CVE-1999-99999", "generate": False, "request_human_review": True},
    )
    assert q.status_code == 200
    body = q.json()
    assert body.get("human_review", {}).get("queued") is True
    reviews = client.get("/api/rag/human-review")
    assert reviews.status_code == 200
    assert reviews.json()["n"] >= 1
    status = client.get("/api/rag/status")
    assert status.status_code == 200
    assert status.json()["strict_verification_gate"] is True
    assert "human_review_path" in status.json()["safety"]


def test_dense_optional_build_smoke(tmp_path, retriever):
    """Build a tiny dense index from fixture TF-IDF."""
    import shutil

    from research.rag.dense import DenseIndex, build_dense_svd
    from research.rag.retrieve import CyberRetriever

    dest = tmp_path / "idx"
    shutil.copytree(FIXTURE, dest)
    meta = build_dense_svd(dest, n_components=8)
    assert meta["n_docs"] > 0
    dense = DenseIndex(dest)
    assert dense.available
    r = CyberRetriever(dest)
    hits = r.retrieve("SQL injection OWASP benchmark", top_k=3)
    assert hits
    assert any(h.get("match") in {"dense_svd", "tfidf", "keyword", "exact_id"} for h in hits)
