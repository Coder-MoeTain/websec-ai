"""Task 6.36 — Threat Intelligence Incremental RAG (mocked; no live APIs; no GPU)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "ti_incremental_v1"
PROD_RAG = ROOT / "datasets" / "retrieval" / "cyber_kb_v1"


@pytest.fixture()
def ti_base(tmp_path: Path) -> Path:
    return tmp_path / "ti_index"


@pytest.fixture()
def fixtures() -> dict:
    return {
        "nvd": json.loads((FIXTURE / "nvd_sample.json").read_text(encoding="utf-8")),
        "cisa_kev": json.loads((FIXTURE / "cisa_kev_sample.json").read_text(encoding="utf-8")),
    }


def test_connector_parsing_nvd(fixtures):
    from research.threat_intel_incremental_v1.connectors.nvd import NvdConnector
    from research.threat_intel_incremental_v1.normalize import normalize_connector_record

    result = NvdConnector().fetch(fixtures=fixtures, max_results=10)
    assert result.ok and not result.live_network_used
    assert len(result.records) == 2
    rec = normalize_connector_record(result.records[0])
    assert rec is not None
    assert rec.canonical_id == "CVE-2024-99991"
    assert "CWE-287" in rec.cwe_ids
    assert rec.kev_status is None  # never fabricate KEV from NVD alone
    assert rec.validation_status == "pending_validation"


def test_connector_parsing_kev(fixtures):
    from research.threat_intel_incremental_v1.connectors.cisa_kev import CisaKevConnector
    from research.threat_intel_incremental_v1.normalize import normalize_connector_record

    result = CisaKevConnector().fetch(fixtures=fixtures, cve_ids=["CVE-2024-99991"])
    assert result.ok and len(result.records) == 1
    rec = normalize_connector_record(result.records[0])
    assert rec is not None
    assert rec.kev_status is True
    assert rec.provenance_class == "source_derived_normalized"


def test_http_retry_on_429(monkeypatch):
    from research.threat_intel_incremental_v1 import http_client

    class FakeResp:
        def __init__(self, code, body=b"{}"):
            self.status = code
            self._body = body

        def read(self):
            return self._body

        def getcode(self):
            return self.status

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class FakeOpener:
        def __init__(self):
            self.calls = 0

        def open(self, req, timeout=30):
            self.calls += 1
            if self.calls < 3:
                return FakeResp(429, b"rate")
            return FakeResp(200, b'{"ok":true}')

    opener = FakeOpener()
    # shorten sleep
    monkeypatch.setattr(http_client.time, "sleep", lambda _s: None)
    result = http_client.get_json("https://example.invalid/x", opener=opener, max_retries=3, backoff_s=0.01)
    assert result.ok
    assert opener.calls == 3
    assert result.attempts == 3


def test_rate_limit_exhausted(monkeypatch):
    from research.threat_intel_incremental_v1 import http_client

    class FakeResp:
        status = 429

        def read(self):
            return b"no"

        def getcode(self):
            return 429

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class FakeOpener:
        def open(self, req, timeout=30):
            return FakeResp()

    monkeypatch.setattr(http_client.time, "sleep", lambda _s: None)
    result = http_client.get_json("https://example.invalid/x", opener=FakeOpener(), max_retries=2, backoff_s=0.01)
    assert not result.ok
    assert result.status_code == 429


def test_duplicate_ingestion_idempotent(ti_base, fixtures):
    from research.threat_intel_incremental_v1.pipeline import run_ingest

    a = run_ingest(fixtures=fixtures, sources=["nvd"], base=ti_base, max_results=10)
    b = run_ingest(fixtures=fixtures, sources=["nvd"], base=ti_base, max_results=10)
    assert a["action_counts"].get("insert", 0) >= 1
    assert b["action_counts"].get("duplicate_noop", 0) >= 1


def test_source_update_versions(ti_base, fixtures):
    from research.threat_intel_incremental_v1.pipeline import run_ingest
    from research.threat_intel_incremental_v1.store import load_current

    run_ingest(fixtures=fixtures, sources=["nvd"], base=ti_base)
    updated = {
        "nvd": json.loads((FIXTURE / "nvd_update.json").read_text(encoding="utf-8")),
    }
    out = run_ingest(fixtures=updated, sources=["nvd"], base=ti_base)
    assert out["action_counts"].get("version_update", 0) >= 1
    rec = load_current("CVE-2024-99991", base=ti_base)
    assert rec is not None
    assert rec.record_version >= 2
    assert "3.2.2" in (rec.description or "")
    # prior version file exists
    assert (ti_base / "versions" / "CVE-2024-99991.v1.json").exists()


def test_retraction(ti_base, fixtures):
    from research.threat_intel_incremental_v1.pipeline import run_ingest
    from research.threat_intel_incremental_v1.store import retrieve, retract_record

    run_ingest(fixtures=fixtures, sources=["nvd"], base=ti_base)
    retract_record("CVE-2024-99991", reason="fixture_retract", base=ti_base)
    hits = retrieve("CVE-2024-99991", base=ti_base)
    assert hits["n_hits"] == 0 or all(h.get("retracted") or h["validation_status"] == "retracted" for h in hits["hits"])
    # with include flag, may appear but not as validated
    hits2 = retrieve("CVE-2024-99991", include_non_validated=True, base=ti_base)
    for h in hits2["hits"]:
        assert h["evidence_role"] != "validated_evidence"


def test_kev_merge_and_conflict_path(ti_base, fixtures):
    from research.threat_intel_incremental_v1.pipeline import run_ingest
    from research.threat_intel_incremental_v1.store import load_current

    run_ingest(fixtures=fixtures, sources=["nvd", "cisa_kev"], base=ti_base, cve_ids=["CVE-2024-99991"])
    rec = load_current("CVE-2024-99991", base=ti_base)
    assert rec is not None
    assert rec.kev_status is True
    assert "nvd" in rec.raw_source_keys and "cisa_kev" in rec.raw_source_keys


def test_provenance_integrity(ti_base, fixtures):
    from research.threat_intel_incremental_v1.pipeline import run_ingest
    from research.threat_intel_incremental_v1.store import load_current

    run_ingest(fixtures=fixtures, sources=["nvd"], base=ti_base)
    rec = load_current("CVE-2024-99991", base=ti_base)
    assert rec.source_record_hash
    assert rec.normalized_record_hash
    assert rec.ingestion_timestamp
    assert rec.source_publication_timestamp == "2024-06-01T00:00:00.000"
    assert rec.transformation_history


def test_incremental_index_integrity(ti_base, fixtures):
    from research.threat_intel_incremental_v1.pipeline import run_ingest

    out = run_ingest(fixtures=fixtures, sources=["nvd"], base=ti_base)
    assert (ti_base / "index" / "documents.jsonl").exists()
    assert (ti_base / "index" / "id_index.json").exists()
    assert (ti_base / "manifests" / "ingestion_manifest.json").exists()
    assert out["manifest"]["production_rag_v1_untouched"] is True
    # production index path not written by this test
    before = None
    man = PROD_RAG / "manifest.json"
    if man.exists():
        before = man.stat().st_mtime_ns
    run_ingest(fixtures=fixtures, sources=["nvd"], base=ti_base)
    if before is not None:
        assert man.stat().st_mtime_ns == before


def test_temporal_cutoff_cases(ti_base, fixtures):
    from research.threat_intel_incremental_v1.pipeline import run_ingest
    from research.threat_intel_incremental_v1.store import load_current

    cutoff = "2025-01-01T00:00:00Z"
    run_ingest(fixtures=fixtures, sources=["nvd"], base=ti_base)
    pre = load_current("CVE-2024-99991", base=ti_base)
    post = load_current("CVE-2025-99992", base=ti_base)
    assert pre is not None and post is not None
    assert (pre.source_publication_timestamp or "") < cutoff
    assert (post.source_publication_timestamp or "") >= "2025-01-01"


def test_agent_abstention_unknown_and_malformed(ti_base, fixtures):
    from research.threat_intel_incremental_v1.agent_prototype import assess
    from research.threat_intel_incremental_v1.pipeline import run_ingest

    run_ingest(fixtures=fixtures, sources=["nvd"], base=ti_base)
    unknown = assess("Is CVE-2099-00001 in production?", base=ti_base)
    assert unknown["answer_class"] == "NOT_MATCHED_IN_AVAILABLE_SOURCES"
    assert "does not prove" in (unknown.get("abstain_reason") or "").lower() or any(
        "does not prove" in c.lower() for c in unknown.get("caveats") or []
    )
    # malformed — use odd pattern that still looks like CVE talk
    bad = assess("Tell me about CVE-ABCD-ZZZZ", base=ti_base)
    assert bad["answer_class"] in {"INSUFFICIENT_EVIDENCE", "NOT_MATCHED_IN_AVAILABLE_SOURCES"}
    assert bad["experimental"] is True
    assert bad["production_agent_unchanged"] is True
    assert bad["frozen_weights_modified"] is False if "frozen_weights_modified" in bad else True


def test_conflicting_evidence_status(ti_base, fixtures):
    from research.threat_intel_incremental_v1.normalize import normalize_nvd_item
    from research.threat_intel_incremental_v1.pipeline import run_ingest
    from research.threat_intel_incremental_v1.store import upsert_record

    run_ingest(fixtures=fixtures, sources=["nvd"], base=ti_base)
    # Force a conflicting annotation path via merge with differing description from kev already tested;
    # quarantine path
    from research.threat_intel_incremental_v1.store import quarantine_record, retrieve

    quarantine_record("CVE-2025-99992", reason="test_quarantine", base=ti_base)
    hits = retrieve("CVE-2025-99992", base=ti_base)
    assert hits["n_hits"] == 0
    hits2 = retrieve("CVE-2025-99992", include_non_validated=True, base=ti_base)
    assert all(h["evidence_role"] != "validated_evidence" for h in hits2["hits"])


def test_live_network_disabled_by_default(fixtures):
    from research.threat_intel_incremental_v1.connectors.nvd import NvdConnector

    # No fixtures key forced empty path
    result = NvdConnector().fetch(use_live_network=False, fixtures=None)
    assert result.live_network_used is False
    assert result.records == []


def test_production_rag_v1_regression_smoke():
    """Existing RAG fixture still loads — TI package does not break CyberRetriever."""
    from research.rag.retrieve import CyberRetriever

    fixture = ROOT / "tests" / "fixtures" / "rag_cyber_kb_v1"
    if not fixture.exists():
        pytest.skip("rag fixture missing")
    r = CyberRetriever(fixture)
    hits = r.retrieve("Explain CVE-2020-0004", top_k=3)
    assert isinstance(hits, list)


def test_no_fabricated_missing_fields(fixtures):
    from research.threat_intel_incremental_v1.connectors.nvd import NvdConnector
    from research.threat_intel_incremental_v1.normalize import normalize_connector_record

    result = NvdConnector().fetch(fixtures=fixtures)
    post = normalize_connector_record(result.records[1])  # CVE-2025-99992 has empty configs/metrics
    assert post is not None
    assert post.cvss == []
    assert post.affected_products == []
    assert "cvss" in post.missing_fields or "affected_products" in post.missing_fields
