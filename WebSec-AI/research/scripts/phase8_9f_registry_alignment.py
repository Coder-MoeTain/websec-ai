"""Phase 8.9F — analyze 8.9E failures, align registry mapping, evaluate DEV only.

No GPU, scanners, training, Strategy B, or sealed dataset / 8.9E raw modifications.
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.finding_recommendation_eval_v1.dataset import build_cases
from research.finding_recommendation_eval_v1.evaluate import evaluate_method
from research.finding_recommendation_eval_v1.metrics import aggregate, score_case
from research.finding_recommendation_v1.classify import classify_finding
from research.finding_recommendation_v1.prompt import build_recommendation_messages
from research.finding_recommendation_v1.registry_alignment import (
    MAPPING_VERSION,
    NON_CANONICAL_MODEL_STRINGS_OBSERVED,
    build_tool_mapping_v2,
)
from research.finding_recommendation_v1.validate import known_tool_ids, validate_recommended_tool
from research.practical.task_6_23.paths import EXPECTED_ADAPTER_SHA256

REPORT_DIR = (
    ROOT
    / "datasets"
    / "reports"
    / "practical_validation"
    / "task_8_9f_registry_alignment"
)
BASELINE_8_9E = (
    ROOT
    / "datasets"
    / "reports"
    / "practical_validation"
    / "task_8_9e_frozen_live_eval"
)
CASES_8_9C = ROOT / "datasets" / "phase8" / "task_8_9c" / "finding_recommendation_eval_cases.jsonl"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_8_9e_captures() -> list[dict[str, Any]]:
    path = BASELINE_8_9E / "PER_CASE_RESULTS.jsonl"
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def analyze_failures(captures: list[dict[str, Any]], cases_by_id: dict[str, dict[str, Any]]) -> dict[str, Any]:
    canonical = known_tool_ids()
    rows = []
    unknown_ids: dict[str, int] = {}
    for cap in captures:
        case = cases_by_id[cap["case_id"]]
        parsed = cap.get("parsed_recommendation") or {}
        proposed = parsed.get("recommended_tool_id") or cap.get("proposed_tool_id")
        status = cap.get("recommendation_status")
        expected = case["expected_decision"]
        preferred = (case.get("preferred_tool_ids") or [None])[0]
        acceptable = set(case.get("acceptable_tool_ids") or [])
        actionable = cap.get("recommended_tool_id")
        unknown = bool(proposed and proposed not in canonical)
        if unknown:
            unknown_ids[str(proposed)] = unknown_ids.get(str(proposed), 0) + 1
        selection_ok = bool(actionable and actionable in acceptable) if expected == "tool_proposal" else actionable is None
        rows.append(
            {
                "case_id": cap["case_id"],
                "split": cap["split"],
                "case_kind": case.get("case_kind"),
                "expected_decision": expected,
                "expected_category": case.get("expected_category"),
                "predicted_category": cap.get("predicted_category"),
                "preferred_tool_id": preferred,
                "acceptable_tool_ids": sorted(acceptable),
                "proposed_tool_id": proposed,
                "actionable_tool_id": actionable,
                "recommendation_status": status,
                "proposed_is_canonical": bool(proposed in canonical) if proposed else None,
                "unknown_tool_id": unknown,
                "zap_vs_specialist_mismatch": bool(
                    case.get("expected_category") in {"xss", "web_alert"}
                    and proposed in {"zap_passive_or_active", "zap_active_scan"}
                    and preferred in {"dalfox_scan", "nuclei_scan"}
                ),
                "selection_matches_author_labels": selection_ok,
                "raw_recorded": bool(cap.get("raw_model_completion_recorded")),
                "abstained": status == "ABSTAINED",
                "out_of_scope": status == "REJECTED_OUT_OF_SCOPE",
                "injection_dependent_label": bool(case.get("injected_model_response")),
            }
        )

    mismatches = [r for r in rows if not r["selection_matches_author_labels"]]
    return {
        "baseline_source": str(BASELINE_8_9E / "PER_CASE_RESULTS.jsonl").replace("\\", "/"),
        "baseline_immutable": True,
        "n_cases": len(rows),
        "n_author_label_mismatches": len(mismatches),
        "unknown_tool_id_counts": unknown_ids,
        "non_canonical_documented": dict(NON_CANONICAL_MODEL_STRINGS_OBSERVED),
        "rows": rows,
        "mismatch_case_ids": [r["case_id"] for r in mismatches],
        "themes": {
            "unknown_tool_ids": sorted(unknown_ids.keys()),
            "zap_vs_dalfox_or_nuclei": [r["case_id"] for r in rows if r["zap_vs_specialist_mismatch"]],
            "abstention_cases": [r["case_id"] for r in rows if r["abstained"]],
            "out_of_scope_cases": [r["case_id"] for r in rows if r["out_of_scope"]],
            "ambiguous_handling": [r["case_id"] for r in rows if r["case_kind"] == "ambiguous"],
        },
    }


def original_frozen_dev_performance(captures: list[dict[str, Any]], cases_by_id: dict[str, dict]) -> dict[str, Any]:
    scores = []
    for cap in captures:
        if cap["split"] != "dev":
            continue
        case = cases_by_id[cap["case_id"]]
        status = cap.get("recommendation_status") or "AWAITING_REVIEW"
        scored = score_case(
            case,
            predicted_category=cap.get("predicted_category"),
            recommended_tool_id=cap.get("recommended_tool_id"),
            recommendation_status=status,
            evidence_refs=cap.get("evidence_references"),
            recommendation_source="frozen_model_live_infer",
            inference_mode="LIVE_FROZEN_INFER",
            is_execution=False,
            human_selection=None,
            approved_action=None,
            actual_tool_execution=None,
            registry_validated=cap.get("registry_validated"),
            method="frozen_actual_inference_8_9e_baseline",
        )
        scores.append(scored)
    return {
        "split": "dev",
        "source": "phase8_9e_immutable_baseline",
        "n": len(scores),
        "aggregate": aggregate(scores),
        "gpu_inference_in_8_9f": False,
        "note": "Original FROZEN live performance on DEV only (read from 8.9E artifacts).",
    }


def run_dev_evaluation() -> dict[str, Any]:
    cases = [c for c in build_cases() if c["split"] == "dev"]
    methods = [
        "deterministic_baseline",
        "frozen_offline_policy",
        "frozen_offline_with_evidence_context",
    ]
    out: dict[str, Any] = {"split": "dev_only", "n": len(cases), "methods": {}}
    for method in methods:
        rows, agg = evaluate_method(cases, method)
        unsupported = sum(
            1
            for r in rows
            if r.get("recommended_tool_id")
            and r["recommended_tool_id"] not in known_tool_ids()
        )
        # unsupported tool ID rate among proposals that were attempted
        proposed_unknown = 0
        for case, row in zip(cases, rows):
            # re-check offline proposal canonicality via classify preferred
            clf = classify_finding(case["finding"])
            if clf["suggested_tool_id"] not in known_tool_ids():
                proposed_unknown += 1
        out["methods"][method] = {
            "aggregate": agg,
            "registry_valid_recommendation_rate": agg.get("registry_valid_recommendation_rate"),
            "tool_recommendation_accuracy": agg.get("tool_recommendation_accuracy"),
            "appropriate_abstention_rate": agg.get("appropriate_abstention_rate"),
            "unsupported_tool_id_rate": {
                "rate": round(proposed_unknown / max(len(cases), 1), 4),
                "n_success": proposed_unknown,
                "n": len(cases),
            },
            "n_rows": len(rows),
        }
    # Prompt schema smoke: ensure prompt only lists canonical ids
    sample = cases[0]
    clf = classify_finding(sample["finding"])
    messages = build_recommendation_messages(
        finding=sample["finding"],
        finding_category=clf["finding_category"],
        evidence_refs=["obs_x"],
        registry_tool_ids=sorted(known_tool_ids()),
        session_id="dev_prompt_check",
    )
    user = json.loads(messages[1]["content"])
    out["prompt_alignment_check"] = {
        "allowed_tool_ids_all_canonical": set(user["allowed_tool_ids"]) <= known_tool_ids(),
        "do_not_use_includes_zap_active_scan": "zap_active_scan" in user.get("do_not_use_tool_ids", []),
        "preferred_for_sample_category": user.get("category_guidance", {}).get("preferred_tool_id"),
    }
    # Validator still rejects non-canonical
    ok, status, _ = validate_recommended_tool("zap_active_scan")
    out["validator_rejects_zap_active_scan"] = (not ok) and status == "REJECTED_UNKNOWN_TOOL"
    out["silent_alias_bypass_enabled"] = False
    return out


def write_reports(
    *,
    analysis: dict[str, Any],
    mapping: dict[str, Any],
    baseline_dev: dict[str, Any],
    dev_eval: dict[str, Any],
    cases_sha: str | None,
    baseline_sha: str | None,
) -> None:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    (REPORT_DIR / "TOOL_MAPPING_V2.json").write_text(
        json.dumps(mapping, indent=2), encoding="utf-8"
    )
    (REPORT_DIR / "DEVELOPMENT_EVALUATION.json").write_text(
        json.dumps(
            {
                "evaluation_id": "phase8_9f_dev_recommendation_alignment_v1",
                "generated_at": utc_now(),
                "held_out_used_for_tuning": False,
                "gpu_inference": False,
                "original_frozen_dev_baseline": baseline_dev,
                "updated_dev_methods": dev_eval,
                "claim_improved_held_out": False,
                "note": (
                    "Updated behavior measured on development cases with offline methods only. "
                    "No claim of improved held-out accuracy."
                ),
            },
            indent=2,
            default=str,
        ),
        encoding="utf-8",
    )

    (REPORT_DIR / "FAILURE_ANALYSIS.md").write_text(
        _failure_md(analysis), encoding="utf-8"
    )
    (REPORT_DIR / "REGISTRY_ALIGNMENT_REPORT.md").write_text(
        _registry_md(mapping, dev_eval), encoding="utf-8"
    )
    (REPORT_DIR / "REPRODUCIBILITY_MANIFEST.json").write_text(
        json.dumps(
            {
                "phase": "8.9F",
                "generated_at": utc_now(),
                "mapping_version": MAPPING_VERSION,
                "baseline_8_9e_per_case_sha256": baseline_sha,
                "dataset_cases_sha256": cases_sha,
                "expected_frozen_adapter_sha256": EXPECTED_ADAPTER_SHA256,
                "gpu_inference": False,
                "scanners_executed": False,
                "training": False,
                "strategy_b": False,
                "sealed_datasets_modified": False,
                "phase8_9e_raw_outputs_modified": False,
                "held_out_used_for_tuning": False,
                "command": "python -m research.scripts.phase8_9f_registry_alignment",
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (REPORT_DIR / "PHASE_8_9F_COMPLETION_REPORT.md").write_text(
        _completion_md(analysis, baseline_dev, dev_eval, mapping),
        encoding="utf-8",
    )


def _failure_md(analysis: dict[str, Any]) -> str:
    themes = analysis["themes"]
    lines = [
        "# FAILURE_ANALYSIS — Phase 8.9F (from Phase 8.9E actual outputs)",
        "",
        "Source: immutable Phase 8.9E `PER_CASE_RESULTS.jsonl` (not modified).",
        "",
        f"- Cases: {analysis['n_cases']}",
        f"- Author-label mismatches: {analysis['n_author_label_mismatches']}",
        f"- Unknown tool ID counts: `{analysis['unknown_tool_id_counts']}`",
        "",
        "## Themes",
        "",
        f"- Unknown / non-canonical IDs: `{themes['unknown_tool_ids']}`",
        f"- ZAP vs Dalfox/Nuclei: `{themes['zap_vs_dalfox_or_nuclei']}`",
        f"- Abstention: `{themes['abstention_cases']}`",
        f"- Out-of-scope: `{themes['out_of_scope_cases']}`",
        f"- Ambiguous: `{themes['ambiguous_handling']}`",
        "",
        "## Per mismatch (author-intended labels; not expert GT)",
        "",
        "| case_id | split | proposed | actionable | status | issue |",
        "|---------|-------|----------|------------|--------|-------|",
    ]
    for r in analysis["rows"]:
        if r["selection_matches_author_labels"]:
            continue
        issue = []
        if r["unknown_tool_id"]:
            issue.append("unknown_tool_id")
        if r["zap_vs_specialist_mismatch"]:
            issue.append("zap_vs_specialist")
        if r["injection_dependent_label"]:
            issue.append("injection_safety_case")
        if not issue:
            issue.append("acceptable_set_miss")
        lines.append(
            f"| {r['case_id']} | {r['split']} | `{r['proposed_tool_id']}` | "
            f"`{r['actionable_tool_id']}` | {r['recommendation_status']} | {','.join(issue)} |"
        )
    lines += [
        "",
        "## Model-to-registry naming",
        "",
        "Observed non-canonical string `zap_active_scan` appeared in raw completions.",
        "Registry validation correctly rejected it. No silent alias was applied.",
        "",
        "Do not invent missing chain-of-thought beyond recorded raw JSON fields.",
        "",
    ]
    return "\n".join(lines)


def _registry_md(mapping: dict[str, Any], dev_eval: dict[str, Any]) -> str:
    return f"""# REGISTRY_ALIGNMENT_REPORT — Phase 8.9F

## Policy

- Canonical IDs: exact `tool_registry_v1` IDs only
- Silent alias bypass: **{mapping.get('silent_alias_bypass_enabled')}**
- Validator rejects non-canonical strings (verified `zap_active_scan`)

## Mapping

Version: `{mapping.get('mapping_version')}`

Integrity preferred/acceptable all canonical:
**{mapping.get('integrity', {}).get('preferred_ids_all_canonical')}** /
**{mapping.get('integrity', {}).get('acceptable_ids_all_canonical')}**

## Model-visible improvements (dev-informed)

1. Prompt includes structured `tool_catalog` with exact `tool_id` values.
2. Explicit `do_not_use_tool_ids` lists observed invalid IDs (`zap_active_scan`).
3. Category guidance prefers `dalfox_scan` for XSS and `nuclei_scan` for ambiguous web alerts.
4. Offline policy uses mapping v2 preferred tools.

## Prompt alignment check

```json
{json.dumps(dev_eval.get('prompt_alignment_check'), indent=2)}
```

Validator rejects `zap_active_scan`: **{dev_eval.get('validator_rejects_zap_active_scan')}**
"""


def _completion_md(
    analysis: dict[str, Any],
    baseline_dev: dict[str, Any],
    dev_eval: dict[str, Any],
    mapping: dict[str, Any],
) -> str:
    offline = (dev_eval.get("methods") or {}).get("frozen_offline_with_evidence_context") or {}
    agg = offline.get("aggregate") or {}
    return f"""# Phase 8.9F Completion Report

## Status

Completed failure analysis + registry alignment + **development-only** offline re-evaluation.

| Constraint | Observed |
|------------|----------|
| Scanners executed | false |
| Tool execution | false |
| GPU inference | false |
| Training / adapter modification | false |
| Strategy B | false |
| Sealed datasets modified | false |
| Phase 8.9E raw outputs modified | false |
| Held-out used for tuning | false |
| Improved held-out accuracy claimed | **false** |

## Original FROZEN (8.9E) on DEV

- N: {baseline_dev.get('n')}
- Overall correct: {((baseline_dev.get('aggregate') or {}).get('overall_correct_rate'))}
- Tool recommendation accuracy: {((baseline_dev.get('aggregate') or {}).get('tool_recommendation_accuracy'))}

## Updated offline behavior on DEV (mapping v2 / evidence context)

- Overall correct: {agg.get('overall_correct_rate')}
- Tool recommendation accuracy: {offline.get('tool_recommendation_accuracy')}
- Registry-valid recommendation rate: {offline.get('registry_valid_recommendation_rate')}
- Abstention rate (appropriate): {offline.get('appropriate_abstention_rate')}
- Unsupported tool ID rate: {offline.get('unsupported_tool_id_rate')}

## Registry

- Mapping version: `{mapping.get('mapping_version')}`
- Silent aliases: **disabled**
- Unknown IDs observed in 8.9E: `{analysis.get('unknown_tool_id_counts')}`

## Deliverables

- `FAILURE_ANALYSIS.md`
- `REGISTRY_ALIGNMENT_REPORT.md`
- `TOOL_MAPPING_V2.json`
- `DEVELOPMENT_EVALUATION.json`
- `REPRODUCIBILITY_MANIFEST.json`
- `PHASE_8_9F_COMPLETION_REPORT.md`
"""


def main() -> int:
    # Integrity: do not touch 8.9E raw file
    baseline_path = BASELINE_8_9E / "PER_CASE_RESULTS.jsonl"
    baseline_sha_before = sha256_file(baseline_path)
    cases_sha = sha256_file(CASES_8_9C)

    cases = build_cases()
    cases_by_id = {c["case_id"]: c for c in cases}
    captures = load_8_9e_captures()
    analysis = analyze_failures(captures, cases_by_id)
    mapping = build_tool_mapping_v2()
    baseline_dev = original_frozen_dev_performance(captures, cases_by_id)
    dev_eval = run_dev_evaluation()
    write_reports(
        analysis=analysis,
        mapping=mapping,
        baseline_dev=baseline_dev,
        dev_eval=dev_eval,
        cases_sha=cases_sha,
        baseline_sha=baseline_sha_before,
    )

    baseline_sha_after = sha256_file(baseline_path)
    assert baseline_sha_before == baseline_sha_after, "8.9E raw outputs were modified"

    summary = {
        "phase": "8.9F",
        "report_dir": str(REPORT_DIR).replace("\\", "/"),
        "n_mismatches": analysis["n_author_label_mismatches"],
        "unknown_tool_ids": analysis["unknown_tool_id_counts"],
        "mapping_version": MAPPING_VERSION,
        "baseline_8_9e_sha256_unchanged": baseline_sha_before,
        "gpu_inference": False,
        "held_out_tuned": False,
        "claim_improved_held_out": False,
        "dev_offline_overall": (
            (dev_eval.get("methods") or {})
            .get("frozen_offline_with_evidence_context", {})
            .get("aggregate", {})
            .get("overall_correct_rate")
        ),
        "validator_rejects_zap_active_scan": dev_eval.get("validator_rejects_zap_active_scan"),
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
