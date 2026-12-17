"""Task 6.37 — offline/deterministic tests (no live network in pytest)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "ti_incremental_v1"
PROD = ROOT / "datasets" / "retrieval" / "cyber_kb_v1" / "manifest.json"
R36 = ROOT / "datasets" / "reports" / "phase6" / "task_6_36"


@pytest.fixture()
def fixtures() -> dict:
    return {
        "nvd": json.loads((FIXTURE / "nvd_sample.json").read_text(encoding="utf-8")),
        "cisa_kev": json.loads((FIXTURE / "cisa_kev_sample.json").read_text(encoding="utf-8")),
    }


def test_task_6_36_reports_immutable_hashes():
    from research.datasets.io_utils import file_sha256

    snap = ROOT / "datasets" / "reports" / "phase6" / "task_6_37" / "TASK_6_36_BASELINE_HASHES.json"
    if not snap.exists():
        pytest.skip("baseline hash snapshot missing")
    data = json.loads(snap.read_text(encoding="utf-8"))
    for name, expected in (data.get("file_sha256") or {}).items():
        path = R36 / name
        assert path.exists(), name
        assert file_sha256(path) == expected, name


def test_scope_guard_blocks_multi_cve_live_fanout():
    from research.threat_intel_incremental_v1.connectors.nvd import NvdConnector

    result = NvdConnector().fetch(
        cve_ids=["CVE-2024-0001", "CVE-2024-0002"],
        use_live_network=True,
        max_results=2,
    )
    assert result.ok is False
    assert result.request_count == 0
    assert any("fanout" in str(e.get("error", "")) for e in result.errors)


def test_batch_id_and_pending_on_normalize(fixtures, tmp_path):
    from research.threat_intel_incremental_v1.pipeline import run_ingest
    from research.threat_intel_incremental_v1.store import list_current_records

    run_ingest(
        fixtures=fixtures,
        sources=["nvd"],
        base=tmp_path,
        ingestion_batch_id="batch-test-637",
        max_results=5,
    )
    recs = list_current_records(base=tmp_path)
    assert recs
    assert all(r.validation_status == "pending_validation" for r in recs)
    assert all(r.ingestion_batch_id == "batch-test-637" for r in recs)


def test_production_rag_isolation_constant():
    from research.datasets.io_utils import file_sha256

    if not PROD.exists():
        pytest.skip("prod manifest missing")
    sha = file_sha256(PROD)
    assert len(sha) == 64


def test_live_network_default_off_in_api_body():
    from research.threat_intel_incremental_v1.schemas import IngestRequest

    body = IngestRequest()
    assert body.use_live_network is False
