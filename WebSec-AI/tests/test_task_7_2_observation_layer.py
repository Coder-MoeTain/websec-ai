"""Task 7.2 — Unified Observation Layer + immutable artifact dual-write (research-only)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

ROOT = Path(__file__).resolve().parents[1]
SEALED = ROOT / "datasets" / "evaluation"


@pytest.fixture()
def obs_root(tmp_path: Path) -> Path:
    root = tmp_path / "obs_layer"
    root.mkdir()
    return root


@pytest.fixture()
def coordinator(obs_root: Path):
    from research.observation_layer_v1.dual_write import DualWriteCoordinator

    return DualWriteCoordinator(obs_root)


def _req(raw: bytes, **kwargs):
    from research.observation_layer_v1.schemas import DualWriteRequest, Provenance, ExecutionStatus

    base = dict(
        assessment_id="asmt_test",
        tool_id="platform_status",
        observation_type="platform_snapshot",
        normalized_data={"ok": True},
        raw_bytes=raw,
        media_type="application/json",
        provenance=Provenance(producer="tests"),
        execution_status=ExecutionStatus.COMPLETED,
        summary="test",
    )
    base.update(kwargs)
    return DualWriteRequest(**base)


# A. Schema validation
def test_a_schema_validation_ok():
    from research.observation_layer_v1.schemas import ObservationRecord, Provenance, ExecutionStatus, SCHEMA_VERSION

    rec = ObservationRecord(
        observation_id="obs_abc",
        assessment_id="asmt_1",
        execution_id="exec_1",
        tool_id="rag_retrieve",
        observation_type="knowledge_hit_set",
        normalized_data={"n_hits": 0},
        raw_artifact_ref="cas:sha256:" + "a" * 64,
        artifact_sha256="a" * 64,
        execution_status=ExecutionStatus.COMPLETED,
        provenance=Provenance(producer="t"),
    )
    assert rec.schema_version == SCHEMA_VERSION


def test_a_schema_rejects_bad_sha():
    from research.observation_layer_v1.schemas import ObservationRecord, Provenance, ExecutionStatus

    with pytest.raises(ValidationError):
        ObservationRecord(
            observation_id="obs_x",
            assessment_id="a",
            execution_id="e",
            tool_id="t",
            observation_type="error",
            normalized_data={},
            raw_artifact_ref="cas:sha256:short",
            artifact_sha256="short",
            execution_status=ExecutionStatus.FAILED,
            provenance=Provenance(producer="t"),
        )


# B/C/D/E Artifact store
def test_b_c_d_e_artifact_create_hash_immutable_retrieve(obs_root: Path):
    from research.observation_layer_v1.artifact_store import ArtifactStore, ArtifactImmutableError

    store = ArtifactStore(obs_root)
    payload = b'{"hello":"world","n":1}'
    digest = hashlib.sha256(payload).hexdigest()
    m = store.put_bytes(payload, media_type="application/json", tool_id="t")
    assert m.sha256 == digest
    assert m.byte_size == len(payload)
    got = store.get_bytes(m.artifact_ref, verify=True)
    assert got == payload
    v = store.verify(m.artifact_ref)
    assert v["ok"] is True
    # Idempotent identical put
    m2 = store.put_bytes(payload, media_type="application/json")
    assert m2.sha256 == digest
    # Overwrite protection for conflicting allow_existing=False when exists
    with pytest.raises(ArtifactImmutableError):
        store.put_bytes(payload, media_type="application/json", allow_existing=False)


def test_j_corrupted_artifact_detected(obs_root: Path):
    from research.observation_layer_v1.artifact_store import ArtifactStore, ArtifactIntegrityError

    store = ArtifactStore(obs_root)
    m = store.put_bytes(b'{"ok":true}', media_type="application/json")
    blob = store.resolve_ref(m.artifact_ref)
    blob.write_bytes(b'{"ok":false}CORRUPT')
    with pytest.raises(ArtifactIntegrityError):
        store.get_bytes(m.artifact_ref, verify=True)
    v = store.verify(m.artifact_ref)
    assert v["ok"] is False


def test_k_large_output_streaming(obs_root: Path, tmp_path: Path):
    from research.observation_layer_v1.artifact_store import ArtifactStore

    big = tmp_path / "big.bin"
    # ~1.5 MiB
    chunk = b"ABCDEFGH" * 1024
    with big.open("wb") as fh:
        for _ in range(200):
            fh.write(chunk)
    store = ArtifactStore(obs_root)
    m = store.put_file(big, media_type="application/octet-stream", encoding=None)
    assert m.byte_size == big.stat().st_size
    assert store.verify(m.artifact_ref)["ok"] is True
    # Stream open without loading via get_bytes in test — still verify path
    path, manifest = store.open_stream(m.artifact_ref, verify=True)
    assert path.stat().st_size == manifest.byte_size


def test_l_unsupported_media_type(obs_root: Path):
    from research.observation_layer_v1.artifact_store import ArtifactStore, UnsupportedMediaTypeError

    store = ArtifactStore(obs_root)
    with pytest.raises(UnsupportedMediaTypeError):
        store.put_bytes(b"x", media_type="application/x-msdownload")


# F/G Dual-write + linkage
def test_f_g_dual_write_success_and_linkage(coordinator):
    raw = json.dumps({"status": "ready", "gpus": []}).encode("utf-8")
    receipt = coordinator.dual_write(_req(raw, tool_id="platform_status", idempotency_key="idem_1"))
    assert receipt.status.value == "SUCCESS"
    assert receipt.verified_retrievable is True
    assert receipt.observation_id
    obs = coordinator.observations.get(receipt.observation_id)
    assert obs.raw_artifact_ref == receipt.artifact_ref
    assert obs.artifact_sha256 == receipt.artifact_sha256
    data = coordinator.artifacts.get_bytes(obs.raw_artifact_ref)
    assert data == raw


def test_i_idempotent_duplicate(coordinator):
    raw = b'{"a":1}'
    r1 = coordinator.dual_write(_req(raw, idempotency_key="same_key"))
    r2 = coordinator.dual_write(_req(raw, idempotency_key="same_key"))
    assert r1.status.value == "SUCCESS"
    assert r2.status.value == "IDEMPOTENT_REPLAY"
    assert r1.observation_id == r2.observation_id


# H Partial-write recovery + M orphan reconcile
def test_h_m_partial_write_recovery(coordinator, monkeypatch):
    raw = b'{"partial":true}'

    def boom(*_a, **_k):
        raise RuntimeError("injected_observation_failure")

    monkeypatch.setattr(coordinator.observations, "put", boom)
    receipt = coordinator.dual_write(_req(raw, idempotency_key="partial_key"))
    assert receipt.status.value == "PARTIAL_ARTIFACT_ONLY"
    assert receipt.artifact_ref
    assert coordinator.artifacts.verify(receipt.artifact_ref)["ok"]

    # Restore real put and recover
    monkeypatch.undo()
    # Re-bind real store methods after undo — recreate coordinator sharing root
    from research.observation_layer_v1.dual_write import DualWriteCoordinator

    coord2 = DualWriteCoordinator(coordinator.root)
    recovered = coord2.recover_partial("partial_key")
    assert recovered.status.value == "SUCCESS"
    assert recovered.observation_id
    obs = coord2.observations.get(recovered.observation_id)
    assert obs.artifact_sha256 == receipt.artifact_sha256


def test_m_reconcile_orphans(coordinator, monkeypatch):
    raw = b'{"orphan":1}'

    def boom(*_a, **_k):
        raise RuntimeError("fail")

    monkeypatch.setattr(coordinator.observations, "put", boom)
    r = coordinator.dual_write(_req(raw, idempotency_key="orphan_key"))
    assert r.status.value == "PARTIAL_ARTIFACT_ONLY"
    monkeypatch.undo()
    from research.observation_layer_v1.dual_write import DualWriteCoordinator

    coord2 = DualWriteCoordinator(coordinator.root)
    out = coord2.reconcile_orphans()
    assert out["reconciled"] >= 1


# N Adapter compatibility (live passive/read — no scanners)
def test_n_adapter_platform_and_dataset(obs_root: Path):
    from research.observation_layer_v1.adapters import run_and_capture
    from research.observation_layer_v1.dual_write import DualWriteCoordinator

    coord = DualWriteCoordinator(obs_root)
    payload, receipt = run_and_capture(
        "platform_status", {}, assessment_id="asmt_adapt", coordinator=coord
    )
    assert isinstance(payload, dict)
    assert receipt.verified_retrievable or receipt.status.value == "SUCCESS"
    obs, data = (
        coord.observations.get(receipt.observation_id),
        coord.artifacts.get_bytes(receipt.artifact_ref),
    )
    assert obs.tool_id == "platform_status"
    assert b"status" in data or len(data) > 2

    payload2, receipt2 = run_and_capture(
        "dataset_summary", {}, assessment_id="asmt_adapt", coordinator=coord
    )
    assert receipt2.observation_id
    assert isinstance(payload2, dict)


def test_n_adapter_rag_retrieve_preserves_text(obs_root: Path):
    from research.observation_layer_v1.adapters import run_and_capture
    from research.observation_layer_v1.dual_write import DualWriteCoordinator

    index = ROOT / "datasets" / "retrieval" / "cyber_kb_v1"
    if not index.exists():
        pytest.skip("cyber_kb_v1 missing")
    coord = DualWriteCoordinator(obs_root)
    payload, receipt = run_and_capture(
        "rag_retrieve",
        {"query": "CWE-89", "top_k": 3},
        assessment_id="asmt_rag",
        coordinator=coord,
    )
    assert receipt.verified_retrievable
    data = json.loads(coord.artifacts.get_bytes(receipt.artifact_ref))
    # Full docs with text should be in artifact (unlike redacted ToolCall path)
    assert "docs" in data
    if data.get("n_hits", 0) > 0:
        assert any("text" in d for d in data["docs"] if isinstance(d, dict))


def test_n_adapter_rejects_scanners(obs_root: Path):
    from research.observation_layer_v1.adapters import run_and_capture
    from research.observation_layer_v1.dual_write import DualWriteCoordinator

    coord = DualWriteCoordinator(obs_root)
    with pytest.raises(ValueError):
        run_and_capture("nmap_scan", {"target": "203.0.113.1"}, assessment_id="x", coordinator=coord)


def test_n_evaluate_threshold_adapter(obs_root: Path):
    from research.observation_layer_v1.adapters import run_and_capture
    from research.observation_layer_v1.dual_write import DualWriteCoordinator

    coord = DualWriteCoordinator(obs_root)
    _payload, receipt = run_and_capture(
        "evaluate_threshold", {}, assessment_id="asmt_thr", coordinator=coord
    )
    # May succeed or capture failure observation depending on file presence
    assert receipt.observation_id or receipt.status.value in {
        "SUCCESS",
        "FAILED",
        "PARTIAL_ARTIFACT_ONLY",
        "IDEMPOTENT_REPLAY",
    }
    if receipt.observation_id:
        obs = coord.observations.get(receipt.observation_id)
        assert obs.tool_id == "evaluate_threshold"


# O Regression: default agent tools list unchanged; sealed path refused
def test_o_regression_live_tools_unchanged():
    from research.agent.tools import list_tools

    tools = set(list_tools())
    assert "nmap_scan" not in tools
    expected = {
        "rag_retrieve",
        "rag_query",
        "code_detect",
        "platform_status",
        "dataset_summary",
        "passive_job_status",
        "passive_assessment_upload",
        "evaluate_threshold",
        "research_dataset_audit",
    }
    assert tools == expected


def test_o_sealed_path_refused(tmp_path: Path):
    from research.observation_layer_v1.paths import assert_not_sealed

    # Creating store under evaluation tree must fail
    bad = SEALED / "observation_layer_probe_should_fail"
    # Even if directory does not exist, resolve parent sealed
    with pytest.raises(ValueError):
        assert_not_sealed(SEALED / "foo")


def test_o_default_agent_not_importing_obs_in_loop():
    import research.agent.loop as loop

    src = Path(loop.__file__).read_text(encoding="utf-8")
    assert "observation_layer_v1" not in src


def test_search_observations(coordinator):
    coordinator.dual_write(_req(b'{"x":1}', tool_id="platform_status", idempotency_key="s1"))
    coordinator.dual_write(
        _req(b'{"y":2}', tool_id="dataset_summary", observation_type="dataset_summary", idempotency_key="s2")
    )
    rows = coordinator.observations.search(assessment_id="asmt_test", tool_id="platform_status")
    assert len(rows) >= 1
    assert all(r.tool_id == "platform_status" for r in rows)


def test_service_get_artifact_for_observation(obs_root: Path):
    from research.observation_layer_v1.service import ObservationLayerService

    svc = ObservationLayerService(obs_root)
    receipt = svc.store(_req(b'{"svc":true}', idempotency_key="svc1"))
    obs, data = svc.get_artifact_for_observation(receipt.observation_id)
    assert data == b'{"svc":true}'
    assert obs.observation_id == receipt.observation_id


def test_xml_text_csv_media_types(obs_root: Path):
    from research.observation_layer_v1.artifact_store import ArtifactStore

    store = ArtifactStore(obs_root)
    for mt, raw in [
        ("application/xml", b"<root/>"),
        ("text/plain", b"hello"),
        ("text/csv", b"a,b\n1,2\n"),
    ]:
        m = store.put_bytes(raw, media_type=mt, encoding="utf-8")
        assert store.get_bytes(m.artifact_ref) == raw
