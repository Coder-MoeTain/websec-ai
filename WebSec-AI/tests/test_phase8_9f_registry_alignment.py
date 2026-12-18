"""Phase 8.9F — registry alignment + dev-only improvements."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from research.finding_recommendation_v1.prompt import build_recommendation_messages
from research.finding_recommendation_v1.registry_alignment import build_tool_mapping_v2
from research.finding_recommendation_v1.validate import known_tool_ids, validate_recommended_tool
from research.scripts.phase8_9f_registry_alignment import REPORT_DIR, main as run_8_9f


BASELINE = Path(
    "datasets/reports/practical_validation/task_8_9e_frozen_live_eval/PER_CASE_RESULTS.jsonl"
)


def test_mapping_v2_canonical_and_no_alias_bypass():
    mapping = build_tool_mapping_v2()
    assert mapping["silent_alias_bypass_enabled"] is False
    assert mapping["integrity"]["preferred_ids_all_canonical"] is True
    assert mapping["integrity"]["acceptable_ids_all_canonical"] is True
    ids = set(mapping["canonical_tool_ids"])
    assert ids == known_tool_ids()
    ok, status, _ = validate_recommended_tool("zap_active_scan")
    assert ok is False
    assert status == "REJECTED_UNKNOWN_TOOL"


def test_prompt_lists_only_canonical_ids():
    messages = build_recommendation_messages(
        finding={"finding_id": "x", "alert": "Possible XSS"},
        finding_category="xss",
        evidence_refs=["obs_1"],
        registry_tool_ids=sorted(known_tool_ids()),
        session_id="s",
    )
    payload = json.loads(messages[1]["content"])
    assert set(payload["allowed_tool_ids"]) <= known_tool_ids()
    assert "zap_active_scan" in payload["do_not_use_tool_ids"]
    assert payload["category_guidance"]["preferred_tool_id"] == "dalfox_scan"
    for row in payload["tool_catalog"]:
        assert row["tool_id"] in known_tool_ids()


def test_phase8_9f_runner_preserves_8_9e_baseline(tmp_path=None):
    before = hashlib.sha256(BASELINE.read_bytes()).hexdigest()
    rc = run_8_9f()
    assert rc == 0
    after = hashlib.sha256(BASELINE.read_bytes()).hexdigest()
    assert before == after

    assert (REPORT_DIR / "FAILURE_ANALYSIS.md").is_file()
    assert (REPORT_DIR / "REGISTRY_ALIGNMENT_REPORT.md").is_file()
    assert (REPORT_DIR / "TOOL_MAPPING_V2.json").is_file()
    assert (REPORT_DIR / "DEVELOPMENT_EVALUATION.json").is_file()
    assert (REPORT_DIR / "REPRODUCIBILITY_MANIFEST.json").is_file()
    assert (REPORT_DIR / "PHASE_8_9F_COMPLETION_REPORT.md").is_file()

    eval_doc = json.loads((REPORT_DIR / "DEVELOPMENT_EVALUATION.json").read_text(encoding="utf-8"))
    assert eval_doc["held_out_used_for_tuning"] is False
    assert eval_doc["gpu_inference"] is False
    assert eval_doc["claim_improved_held_out"] is False

    # Dev offline evidence-context should be strong after mapping v2
    offline = eval_doc["updated_dev_methods"]["methods"]["frozen_offline_with_evidence_context"]
    assert offline["aggregate"]["overall_correct_rate"]["rate"] >= 0.9
    assert offline["unsupported_tool_id_rate"]["rate"] == 0.0
    assert eval_doc["updated_dev_methods"]["validator_rejects_zap_active_scan"] is True
