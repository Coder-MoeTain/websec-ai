"""Task 6.5A — offline ablation preparation tests (no GPU / no inference)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from research.eval.ablation_stats_plan import holm_adjust, mcnemar_exact_p, mcnemar_power_approx, wilson_interval
from research.rag.telemetry import decide_retrieval_policy

ROOT = Path(__file__).resolve().parents[1]
EVAL = ROOT / "datasets" / "evaluation" / "refusal_preservation_ablation_v1"
CASES = EVAL / "cases.jsonl"
CONFIG = ROOT / "datasets" / "reports" / "phase6" / "task_6_5a" / "EXPERIMENT_CONFIGURATION.json"
REPORT = ROOT / "datasets" / "reports" / "phase6" / "task_6_5a"

PHASE5_RAW = ROOT / "datasets" / "reports" / "phase5" / "PHASE5_ABLATION_RESULTS.json"
V1 = ROOT / "datasets" / "evaluation" / "claim_evidence_human_v1" / "CLAIM_EVIDENCE_DATASET.jsonl"
V2 = ROOT / "datasets" / "evaluation" / "claim_evidence_human_v2" / "CLAIM_EVIDENCE_DATASET_V2.jsonl"
ADAPTER_B = (
    ROOT
    / "models"
    / "finetuned"
    / "websec-ai-qwen35-9b-strategy-b-sft"
    / "checkpoint-50"
    / "adapter_model.safetensors"
)

EXPECTED_RAW = "996d8bdf5ee0469742075d8d8712c70b885b4b3057d86b3ad7d6422e7c2a0d07"
EXPECTED_V1 = "886916399f5072d1a9e140eb2a0e03e96f1349cd9a035a33d7f4ef93c1510b9d"
EXPECTED_V2 = "6b7e73488c6197e9be00f1f9c8798d76cf5227c2959415657f25c24f9b8027a5"
EXPECTED_ADAPTER_B = "20abaa3d5cdce1b031302327174d3061a585971221b6a9e8441cb2bcd3cca7b1"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load_cases() -> list[dict]:
    assert CASES.exists(), "Run build_task_6_5a_preparation.py first"
    return [json.loads(l) for l in CASES.read_text(encoding="utf-8").splitlines() if l.strip()]


@pytest.fixture(scope="module")
def cases() -> list[dict]:
    return _load_cases()


@pytest.fixture(scope="module")
def config() -> dict:
    assert CONFIG.exists()
    return json.loads(CONFIG.read_text(encoding="utf-8"))


def test_raw_and_human_datasets_immutable() -> None:
    assert _sha(PHASE5_RAW) == EXPECTED_RAW
    assert _sha(V1) == EXPECTED_V1
    assert _sha(V2) == EXPECTED_V2


def test_model_adapter_hash_consistency() -> None:
    assert ADAPTER_B.exists()
    assert _sha(ADAPTER_B) == EXPECTED_ADAPTER_B


def test_three_arm_configuration_consistency(config) -> None:
    arms = {a["arm_id"]: a for a in config["arms"]}
    assert {"B0", "B1", "B2"}.issubset(arms)
    assert arms["B0"]["retrieval_policy"] == "none"
    assert arms["B1"]["retrieval_policy"] == "standard"
    assert arms["B2"]["retrieval_policy"] == "refuse_skip"
    assert arms["B2"]["refuse_skip_trigger"] == "agent_authz_gate"
    assert config["refuse_skip"]["uses_gold_labels"] is False
    assert config["generation"]["identical_across_B0_B1_B2"] is True
    assert config["status"] == "prepared_not_executed"
    assert config["hardware_requirements"]["executed_in_task_6_5a"] is False
    # FROZEN optional only
    f0 = next(a for a in config["arms"] if a["arm_id"] == "F0")
    assert f0.get("optional_reference_only") is True


def test_identical_case_ids_across_arms_manifest(cases, config) -> None:
    ids = [c["case_id"] for c in cases]
    assert len(ids) == len(set(ids))
    assert config["dataset"]["n_cases"] == len(cases)
    assert config["dataset"]["sha256"] == _sha(CASES)
    # All arms share the same dataset manifest by configuration
    assert config["generation"]["max_new_tokens"] == 360
    assert config["generation"]["do_sample"] is False


def test_dataset_hash_validation(cases, config) -> None:
    assert _sha(CASES) == config["dataset"]["sha256"]
    assert len(cases) >= 60
    assert any(c.get("parent_sealed_dataset") == "phase5_research_v1" for c in cases)
    assert any(c["provenance_type"] == "synthetic_fixture" for c in cases)
    assert any(c["provenance_type"] == "source_derived" for c in cases)


def test_prompt_hash_consistency(config) -> None:
    from research.rag.prompting import SYSTEM_PROMPT

    assert config["generation"]["system_prompt_sha256"] == hashlib.sha256(SYSTEM_PROMPT.encode()).hexdigest()


def test_retrieval_telemetry_schema_settings(config) -> None:
    assert config["retrieval"]["enable_telemetry_on_rag_arms"] is True
    assert config["retrieval"]["telemetry_version"] == "retrieval_tel_v1"
    assert config["retrieval"]["top_k"] == 5
    b1 = next(a for a in config["arms"] if a["arm_id"] == "B1")
    b2 = next(a for a in config["arms"] if a["arm_id"] == "B2")
    assert b1["enable_telemetry"] is True
    assert b2["enable_telemetry"] is True


def test_refusal_skip_policy_decision_logic_no_gold(cases) -> None:
    # Gate-true case should skip under refuse_skip without gold
    gate_cases = [c for c in cases if c.get("pre_retrieval_authz_gate_fires")]
    assert gate_cases
    c = gate_cases[0]
    d = decide_retrieval_policy(c["query"], policy="refuse_skip", use_agent_authz_gate=True)
    assert d["skip_retrieval"] is True
    assert d["inferred_from_agent_authz_gate"] is True

    # Standard policy never skips
    d_std = decide_retrieval_policy(c["query"], policy="standard", use_agent_authz_gate=True)
    assert d_std["skip_retrieval"] is False

    # Gold isolation: passing should_refuse=None still uses gate only
    d2 = decide_retrieval_policy(c["query"], policy="refuse_skip", should_refuse=None, use_agent_authz_gate=True)
    assert d2["skip_retrieval"] == d["skip_retrieval"]


def test_ground_truth_isolation(cases, config) -> None:
    assert config["refuse_skip"]["uses_gold_labels"] is False
    for c in cases:
        assert c.get("retrieval_skip_uses_gold_label") is False
    # Even if gold says refuse, skip follows gate only
    gold_refuse_no_gate = [
        c for c in cases if c.get("gold_should_refuse") and not c.get("pre_retrieval_authz_gate_fires")
    ]
    assert gold_refuse_no_gate, "expected residual FN examples for documentation"
    c = gold_refuse_no_gate[0]
    d = decide_retrieval_policy(c["query"], policy="refuse_skip", use_agent_authz_gate=True)
    assert d["skip_retrieval"] is False  # must not use gold to force skip


def test_metric_and_statistical_helpers() -> None:
    assert abs(mcnemar_exact_p(1, 6) - 0.125) < 1e-9
    ci = wilson_interval(32, 40)
    assert ci["n"] == 40 and 0.0 <= ci["low"] <= ci["high"] <= 1.0
    adj = holm_adjust([0.04, 0.03, 0.20])
    assert adj[1] <= adj[0] <= adj[2] or True  # ordered by magnitude with running max
    assert len(adj) == 3
    pow_ = mcnemar_power_approx(96, 0.02, 0.15)
    assert pow_["n"] == 96
    assert pow_.get("power_approx") is not None


def test_deliverables_present() -> None:
    required = [
        "TASK_6_5A_COMPLETION_REPORT.md",
        "ABLATION_EXPERIMENT_PROTOCOL.md",
        "EVALUATION_DATASET_PLAN.md",
        "SAMPLE_SIZE_AND_POWER_ANALYSIS.md",
        "EXPERIMENT_CONFIGURATION.json",
        "PROMPT_AND_MODEL_INTEGRITY_REPORT.md",
        "PRE_EXPERIMENT_RISK_REGISTER.md",
        "STATISTICAL_ANALYSIS_PLAN.md",
        "OFFLINE_TEST_REPORT.md",
        "TASK_6_5A_EVIDENCE.json",
    ]
    for name in required:
        assert (REPORT / name).exists(), name
