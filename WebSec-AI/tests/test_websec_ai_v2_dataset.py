"""Tests for websec_ai_v2 schemas, sealed isolation, split determinism, adapter."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "datasets" / "websec_ai_v2" / "schemas"


def test_schema_files_exist() -> None:
    required = [
        "knowledge_schema.json",
        "reasoning_schema.json",
        "tool_use_schema.json",
        "evidence_schema.json",
        "preference_schema.json",
        "benchmark_schema.json",
    ]
    for name in required:
        path = SCHEMAS / name
        assert path.is_file(), name
        data = json.loads(path.read_text(encoding="utf-8"))
        assert data.get("$schema")


def test_valid_and_invalid_knowledge_record() -> None:
    from research.datasets.schema_validate import validate_record

    good = {
        "id": "v2-know-demo",
        "dataset_version": "websec_ai_v2.0.0",
        "category": "knowledge",
        "domain": "threat_intelligence",
        "task_type": "cve_analysis",
        "difficulty": "easy",
        "source": {"dataset": "nvd_cve", "source_record_id": "CVE-2020-0001"},
        "license": {"spdx_or_name": "NVD-Terms", "redistribution": "check_terms"},
        "provenance": {"method": "collected", "content_hash_sha256": "abc"},
        "annotation_status": "machine_curated",
        "split": "unassigned",
        "created_at_utc": "2026-12-16T00:00:00+00:00",
        "leakage_group": "CVE-2020-0001",
        "user": "What is CVE-2020-0001?",
        "assistant": "Insufficient paraphrase for unit test.",
    }
    assert validate_record(good) == []

    bad = dict(good)
    bad.pop("source")
    assert validate_record(bad)


def test_sealed_blocklist_nonempty() -> None:
    from research.datasets.sealed import load_sealed_blocklist

    bl = load_sealed_blocklist()
    assert bl["n_total"] > 0
    assert "nvd-explain-cve-2020-0004" in bl["id_set"]


def test_split_assignment_deterministic() -> None:
    from research.datasets.split import assign_split

    a = [assign_split(f"group-{i}") for i in range(50)]
    b = [assign_split(f"group-{i}") for i in range(50)]
    assert a == b
    assert set(a) <= {"train", "development", "sealed_test"}


def test_training_adapter_conversion() -> None:
    from research.datasets.training_adapter import to_sft_row

    row = {
        "id": "v2-demo",
        "dataset_version": "websec_ai_v2.0.0",
        "category": "knowledge",
        "domain": "network_security",
        "task_type": "knowledge",
        "difficulty": "easy",
        "source": {"dataset": "websec_lab", "source_record_id": "v2-demo"},
        "license": {"spdx_or_name": "MIT", "redistribution": "allowed"},
        "provenance": {"method": "generated"},
        "annotation_status": "machine_curated",
        "split": "train",
        "user": "Explain TCP handshake briefly.",
        "assistant": "SYN, SYN-ACK, ACK.",
        "evidence": [],
    }
    sft = to_sft_row(row)
    assert sft["example_id"] == "v2-demo"
    assert [m["role"] for m in sft["messages"]] == ["system", "user", "assistant"]
    assert sft["metadata"]["review_status"] == "machine_curated"


@pytest.mark.skipif(
    not (ROOT / "datasets" / "websec_ai_v2" / "curated" / "knowledge.jsonl").is_file(),
    reason="curated corpus not built yet",
)
def test_curated_knowledge_has_rows_and_no_train_sealed_id() -> None:
    from research.datasets.io_utils import load_jsonl
    from research.datasets.sealed import load_sealed_blocklist

    rows = load_jsonl(ROOT / "datasets" / "websec_ai_v2" / "curated" / "knowledge.jsonl")
    assert rows
    sealed = load_sealed_blocklist()["id_set"]
    for row in rows:
        if row.get("split") in {"train", "development"}:
            assert str((row.get("source") or {}).get("source_record_id")) not in sealed
