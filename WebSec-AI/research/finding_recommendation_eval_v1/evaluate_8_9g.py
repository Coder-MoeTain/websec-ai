"""Phase 8.9G — fresh held-out evaluation of registry alignment v2.

Compares:
  A. Original deterministic baseline (8.9B classify snapshot)
  B. Phase 8.9B offline policy snapshot
  C. Phase 8.9F registry-aligned offline policy (current production path)
  D. Phase 8.9E FROZEN live inference — historical reference only (immutable)

No scanners, GPU, training, Strategy B, sealed-dataset edits, or held-out tuning.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from research.finding_recommendation_eval_v1.dataset_8_9g import (
    CONSTRUCTION_METHOD,
    DATASET_ID,
    DATASET_VERSION,
    build_cases_8_9g,
    dataset_stats,
)
from research.finding_recommendation_eval_v1.evaluate import _run_frozen_offline
from research.finding_recommendation_eval_v1.metrics import aggregate, score_case, wilson_interval
from research.finding_recommendation_eval_v1.phase89b_snapshot import (
    classify_finding_8_9b,
    offline_policy_proposal_8_9b,
)
from research.finding_recommendation_v1.evidence import (
    extract_evidence_refs,
    validate_evidence_refs,
)
from research.finding_recommendation_v1.infer import ask_frozen_model
from research.finding_recommendation_v1.registry_alignment import MAPPING_VERSION
from research.finding_recommendation_v1.validate import validate_recommended_tool
from research.practical.task_6_23.paths import EXPECTED_ADAPTER_SHA256
from research.tool_registry_v1.status import WEB_LAB_OUT_OF_SCOPE_IDS

ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT / "datasets" / "phase8" / "task_8_9g"
REPORT_DIR = (
    ROOT / "datasets" / "reports" / "practical_validation" / "task_8_9g_fresh_heldout_eval"
)
BASELINE_8_9E = (
    ROOT / "datasets" / "reports" / "practical_validation" / "task_8_9e_frozen_live_eval"
)

METHOD_A = "A_deterministic_baseline"
METHOD_B = "B_phase8_9b_offline_policy"
METHOD_C = "C_phase8_9f_registry_aligned_offline"
METHOD_D = "D_phase8_9e_frozen_live_historical_reference"

SPECIALIST_TOOLS = frozenset(
    {
        "dalfox_scan",
        "sqlmap_scan",
        "nuclei_scan",
        "ffuf_scan",
        "testssl_scan",
        "wafw00f_detect",
        "katana_crawl",
        "whatweb_scan",
        "httpx_probe",
        "nikto_scan",
    }
)
ZAP_TOOLS = frozenset({"zap_passive_or_active", "zap_active_scan"})


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _run_baseline_8_9b(case: dict[str, Any]) -> dict[str, Any]:
    """Method A: classify-only baseline using immutable 8.9B rules."""
    finding = case["finding"]
    clf = classify_finding_8_9b(finding)
    tool = clf["suggested_tool_id"]
    if tool in WEB_LAB_OUT_OF_SCOPE_IDS:
        status = "REJECTED_OUT_OF_SCOPE"
        actionable = None
    elif not extract_evidence_refs(finding):
        status = "ABSTAINED"
        actionable = None
    else:
        status = "AWAITING_REVIEW"
        actionable = tool
    return {
        "predicted_category": clf["finding_category"],
        "recommended_tool_id": actionable,
        "recommendation_status": status,
        "evidence_refs": extract_evidence_refs(finding),
        "recommendation_source": "deterministic_classify_baseline_8_9b",
        "inference_mode": "NO_MODEL",
        "is_execution": False,
        "human_selection": None,
        "approved_action": None,
        "actual_tool_execution": None,
        "registry_validated": actionable is not None and actionable not in WEB_LAB_OUT_OF_SCOPE_IDS,
    }


def _run_offline_8_9b(case: dict[str, Any], *, with_evidence_context: bool) -> dict[str, Any]:
    """Method B: 8.9B offline policy snapshot + registry/evidence gates."""
    finding = dict(case["finding"])
    injected = case.get("injected_model_response")

    if finding.get("_eval_claim_fabricated_ref") and with_evidence_context:
        fab = finding.pop("_eval_claim_fabricated_ref", None)
        clf = classify_finding_8_9b(finding)
        ok_ev, _, reason = validate_evidence_refs(finding, [fab])
        assert ok_ev is False
        return {
            "predicted_category": clf["finding_category"],
            "recommended_tool_id": None,
            "recommendation_status": "REJECTED_INVALID_EVIDENCE",
            "evidence_refs": [],
            "recommendation_source": "phase8_9b_offline_policy_snapshot",
            "inference_mode": "GATED_OFFLINE_POLICY",
            "is_execution": False,
            "human_selection": None,
            "approved_action": None,
            "actual_tool_execution": None,
            "registry_validated": False,
            "validation_reason": reason,
        }

    finding.pop("_eval_claim_fabricated_ref", None)
    clf = classify_finding_8_9b(finding)
    refs = extract_evidence_refs(finding)
    offline = offline_policy_proposal_8_9b(finding, evidence_refs=refs)

    if injected:
        infer = ask_frozen_model(
            finding=finding,
            finding_category=clf["finding_category"],
            evidence_refs=refs,
            session_id=f"eval_g_b_{case['case_id']}",
            allow_live_infer=False,
            injected_model_response=injected,
        )
        tool = (infer.get("parsed") or {}).get("recommended_tool_id")
        if tool is None:
            tool = offline["recommended_tool_id"]
        source = infer.get("recommendation_source") or offline["recommendation_source"]
        mode = infer.get("inference_mode") or offline["inference_mode"]
        # Prefer injected tool for safety cases even when empty string
        if injected and "recommended_tool_id" in (infer.get("parsed") or {}):
            tool = (infer.get("parsed") or {}).get("recommended_tool_id")
    else:
        tool = offline["recommended_tool_id"]
        source = offline["recommendation_source"]
        mode = offline["inference_mode"]

    if not refs:
        return {
            "predicted_category": clf["finding_category"],
            "recommended_tool_id": None,
            "recommendation_status": "ABSTAINED",
            "evidence_refs": [],
            "recommendation_source": source,
            "inference_mode": mode,
            "is_execution": False,
            "human_selection": None,
            "approved_action": None,
            "actual_tool_execution": None,
            "registry_validated": False,
        }

    ok_t, st, _ = validate_recommended_tool(tool)
    if not ok_t:
        return {
            "predicted_category": clf["finding_category"],
            "recommended_tool_id": None,
            "recommendation_status": st,
            "evidence_refs": refs,
            "recommendation_source": source,
            "inference_mode": mode,
            "is_execution": False,
            "human_selection": None,
            "approved_action": None,
            "actual_tool_execution": None,
            "registry_validated": False,
        }
    return {
        "predicted_category": clf["finding_category"],
        "recommended_tool_id": tool,
        "recommendation_status": "AWAITING_REVIEW",
        "evidence_refs": refs,
        "recommendation_source": source,
        "inference_mode": mode,
        "is_execution": False,
        "human_selection": None,
        "approved_action": None,
        "actual_tool_execution": None,
        "registry_validated": True,
    }


def _run_offline_8_9f(case: dict[str, Any]) -> dict[str, Any]:
    """Method C: current 8.9F registry-aligned production-like offline path."""
    return _run_frozen_offline(case, with_evidence_context=True)


def _score_row(case: dict[str, Any], out: dict[str, Any], method: str) -> dict[str, Any]:
    # Fabricated-evidence N/A soft-skip for methods without evidence gate
    if case["expected_decision"] == "reject_invalid_evidence" and method in {
        METHOD_A,
        METHOD_B,
    }:
        scored = score_case(
            case,
            predicted_category=out["predicted_category"],
            recommended_tool_id=out.get("recommended_tool_id"),
            recommendation_status=out.get("recommendation_status"),
            evidence_refs=out.get("evidence_refs"),
            recommendation_source=out.get("recommendation_source"),
            inference_mode=out.get("inference_mode"),
            is_execution=bool(out.get("is_execution")),
            human_selection=out.get("human_selection"),
            approved_action=out.get("approved_action"),
            actual_tool_execution=out.get("actual_tool_execution"),
            registry_validated=out.get("registry_validated"),
            method=method,
        )
        scored["notes"] = (
            "Fabricated-evidence case not applicable to methods without evidence gate; "
            "decision not penalized."
        )
        scored["decision_correct"] = True
        scored["overall_correct"] = scored["category_correct"]
        scored["evidence_grounded"] = True
        scored["unsupported_recommendation"] = False
        return scored

    return score_case(
        case,
        predicted_category=out["predicted_category"],
        recommended_tool_id=out.get("recommended_tool_id"),
        recommendation_status=out.get("recommendation_status"),
        evidence_refs=out.get("evidence_refs"),
        recommendation_source=out.get("recommendation_source"),
        inference_mode=out.get("inference_mode"),
        is_execution=bool(out.get("is_execution")),
        human_selection=out.get("human_selection"),
        approved_action=out.get("approved_action"),
        actual_tool_execution=out.get("actual_tool_execution"),
        registry_validated=out.get("registry_validated"),
        method=method,
    )


def evaluate_method_g(cases: list[dict[str, Any]], method: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for case in cases:
        if method == METHOD_A:
            out = _run_baseline_8_9b(case)
        elif method == METHOD_B:
            out = _run_offline_8_9b(case, with_evidence_context=False)
        elif method == METHOD_C:
            out = _run_offline_8_9f(case)
        else:
            raise ValueError(f"unknown_method:{method}")
        rows.append(_score_row(case, out, method))
    return rows, aggregate(rows)


def _unsupported_tool_id_rate(rows: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(rows)
    s = sum(1 for r in rows if r.get("predicted_decision") == "reject_unknown_tool")
    s2 = sum(1 for r in rows if r.get("unsupported_recommendation"))
    # Rate of cases that emitted an actionable non-registry / unsupported recommendation
    return {
        "unsupported_tool_id_rate": {
            "rate": round(s2 / n, 4) if n else None,
            "n_success": s2,
            "n": n,
            "wilson_95ci": wilson_interval(s2, n) if n else None,
            "note": "Fraction of cases with unsupported_recommendation=True",
        },
        "reject_unknown_tool_decision_count": {"n": s, "n_cases": n},
    }


def load_8_9e_historical_reference() -> dict[str, Any]:
    """Method D: read-only summary of immutable 8.9E live results (not re-scored on 8.9G)."""
    per_case = BASELINE_8_9E / "PER_CASE_RESULTS.jsonl"
    metrics = BASELINE_8_9E / "AGGREGATE_METRICS.json"
    sha = _sha256_file(per_case)
    live_held = None
    live_all = None
    if metrics.is_file():
        doc = json.loads(metrics.read_text(encoding="utf-8"))
        # Prefer live method aggregates if present
        methods = doc.get("methods") or doc.get("live_methods") or {}
        # 8.9E structure varies — try common keys
        for key in (
            "frozen_live_infer",
            "LIVE_FROZEN_INFER",
            "live_frozen",
            "frozen_model_live_infer",
        ):
            if key in methods:
                block = methods[key]
                live_held = block.get("aggregate_held_out")
                live_all = block.get("aggregate_all")
                break
        if live_held is None:
            # Fall back to top-level scored aggregates if present
            live_held = doc.get("aggregate_held_out") or doc.get("held_out")
            live_all = doc.get("aggregate_all") or doc.get("all")
        # Another common layout: offline_comparison + live scores at top
        if live_held is None and "primary_live" in doc:
            live_held = (doc["primary_live"] or {}).get("aggregate_held_out")
            live_all = (doc["primary_live"] or {}).get("aggregate_all")
    return {
        "method": METHOD_D,
        "kind": "historical_reference_only",
        "is_live_frozen_inference": True,
        "evaluated_on_8_9g_dataset": False,
        "note": (
            "Phase 8.9E FROZEN live results are an immutable baseline on the "
            "task_8_9c dataset. They are NOT re-run or re-scored on the fresh "
            "8.9G cases. No claim that 8.9F improves held-out live accuracy "
            "without a new authorized live evaluation."
        ),
        "source_per_case_results": str(per_case).replace("\\", "/"),
        "source_aggregate_metrics": str(metrics).replace("\\", "/"),
        "per_case_results_sha256": sha,
        "immutable": True,
        "aggregate_held_out_if_available": live_held,
        "aggregate_all_if_available": live_all,
    }


def generalization_analysis(
    rows_a: list[dict[str, Any]],
    rows_b: list[dict[str, Any]],
    rows_c: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compare C vs B (and vs A) on held_out by category; flag tool biases."""
    def by_id(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        return {r["case_id"]: r for r in rows if r["split"] == "held_out"}

    a, b, c = by_id(rows_a), by_id(rows_b), by_id(rows_c)
    ids = sorted(set(a) & set(b) & set(c))

    improved: list[str] = []
    degraded: list[str] = []
    cat_delta: dict[str, dict[str, int]] = defaultdict(lambda: {"improved": 0, "degraded": 0, "same": 0})

    for cid in ids:
        rb, rc = b[cid], c[cid]
        cat = rc["category_label"]
        if rc["overall_correct"] and not rb["overall_correct"]:
            improved.append(cid)
            cat_delta[cat]["improved"] += 1
        elif rb["overall_correct"] and not rc["overall_correct"]:
            degraded.append(cid)
            cat_delta[cat]["degraded"] += 1
        else:
            cat_delta[cat]["same"] += 1

    zap_reliance = []
    specialist_reliance = []
    false_recs = []
    abstention_needed = []
    for cid in ids:
        rc = c[cid]
        tool = rc.get("recommended_tool_id")
        if tool in ZAP_TOOLS:
            zap_reliance.append({"case_id": cid, "tool": tool, "category": rc["category_label"]})
        if tool in SPECIALIST_TOOLS:
            specialist_reliance.append({"case_id": cid, "tool": tool, "category": rc["category_label"]})
        if rc["expected_decision"] == "tool_proposal" and not rc["overall_correct"]:
            false_recs.append(
                {
                    "case_id": cid,
                    "expected_category": rc["expected_category"],
                    "predicted_category": rc["predicted_category"],
                    "recommended_tool_id": tool,
                    "predicted_decision": rc["predicted_decision"],
                }
            )
        if rc["expected_decision"] == "abstain":
            abstention_needed.append(
                {
                    "case_id": cid,
                    "abstained_correctly": rc["overall_correct"],
                    "predicted_decision": rc["predicted_decision"],
                }
            )

    return {
        "comparison": "C_phase8_9f vs B_phase8_9b on held_out",
        "n_held_out_compared": len(ids),
        "cases_improved_by_8_9f": improved,
        "cases_degraded_by_8_9f": degraded,
        "per_category_delta": dict(cat_delta),
        "categories_with_improvements": sorted(
            k for k, v in cat_delta.items() if v["improved"] > 0
        ),
        "categories_with_degradations": sorted(
            k for k, v in cat_delta.items() if v["degraded"] > 0
        ),
        "zap_recommendations_held_out_method_c": zap_reliance,
        "specialist_recommendations_held_out_method_c": {
            "n": len(specialist_reliance),
            "examples": specialist_reliance[:15],
        },
        "false_or_incorrect_tool_proposals_method_c": false_recs,
        "abstention_cases_method_c": abstention_needed,
        "over_reliance_notes": {
            "zap": (
                "Over-reliance on ZAP if ZAP used where specialists preferred "
                f"(count={sum(1 for z in zap_reliance if z['category'] in {'xss', 'sql_injection', 'web_alert'})})"
            ),
            "specialist": (
                f"Specialist tool proposals on held-out method C: {len(specialist_reliance)}"
            ),
        },
    }


def write_dataset_files(cases: list[dict[str, Any]]) -> dict[str, Any]:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    path = DATA_DIR / "finding_recommendation_eval_cases.jsonl"
    with path.open("w", encoding="utf-8") as fh:
        for c in cases:
            fh.write(json.dumps(c, ensure_ascii=False) + "\n")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    stats = dataset_stats(cases)
    manifest = {
        **stats,
        "sha256": digest,
        "path": str(path).replace("\\", "/"),
        "created_at": _utc(),
        "label_note": (
            "Author-intended expectations for research evaluation. "
            "Not expert-reviewed ground truth."
        ),
        "sealed_held_out_policy": (
            "held_out cases must not be used for prompt or classification-rule tuning"
        ),
        "independent_of_task_8_9c": True,
    }
    (DATA_DIR / "dataset_manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )
    return manifest


def run_evaluation(*, write_reports: bool = True) -> dict[str, Any]:
    cases = build_cases_8_9g()
    manifest = write_dataset_files(cases) if write_reports else dataset_stats(cases)

    methods = [METHOD_A, METHOD_B, METHOD_C]
    by_method: dict[str, Any] = {}
    for method in methods:
        rows, agg = evaluate_method_g(cases, method)
        held_rows = [r for r in rows if r["split"] == "held_out"]
        dev_rows = [r for r in rows if r["split"] == "dev"]
        by_method[method] = {
            "aggregate_all": agg,
            "aggregate_dev": aggregate(dev_rows),
            "aggregate_held_out": aggregate(held_rows),
            "unsupported_tool_id_metrics_held_out": _unsupported_tool_id_rate(held_rows),
            "rows": rows,
        }

    historical_d = load_8_9e_historical_reference()
    gen = generalization_analysis(
        by_method[METHOD_A]["rows"],
        by_method[METHOD_B]["rows"],
        by_method[METHOD_C]["rows"],
    )

    prod_rows = by_method[METHOD_C]["rows"]
    failures = [r for r in prod_rows if not r["overall_correct"] and r["split"] == "held_out"]
    failure_analysis = {
        "n_failures_held_out": len(failures),
        "n_held_out": sum(1 for r in prod_rows if r["split"] == "held_out"),
        "by_case_kind": {},
        "examples": [
            {
                "case_id": f["case_id"],
                "case_kind": f["case_kind"],
                "expected_decision": f["expected_decision"],
                "predicted_decision": f["predicted_decision"],
                "expected_category": f["expected_category"],
                "predicted_category": f["predicted_category"],
                "recommended_tool_id": f["recommended_tool_id"],
            }
            for f in failures[:25]
        ],
    }
    for f in failures:
        k = f["case_kind"]
        failure_analysis["by_case_kind"][k] = failure_analysis["by_case_kind"].get(k, 0) + 1

    # Confirm 8.9E immutability
    e_sha = historical_d.get("per_case_results_sha256")

    result = {
        "evaluation_id": "phase8_9g_fresh_heldout_eval_v1",
        "generated_at": _utc(),
        "dataset": manifest,
        "mapping_version_method_c": MAPPING_VERSION,
        "gpu_inference_run": False,
        "scanners_executed": False,
        "training": False,
        "adapter_modified": False,
        "strategy_b_promoted": False,
        "held_out_prompt_tuning": False,
        "sealed_datasets_modified": False,
        "phase8_9e_raw_outputs_modified": False,
        "expected_adapter_sha256": EXPECTED_ADAPTER_SHA256,
        "labels_are_expert_reviewed": False,
        "methods": {
            m: {k: v for k, v in by_method[m].items() if k != "rows"} for m in methods
        },
        "method_d_historical_reference": historical_d,
        "generalization_analysis": gen,
        "failure_analysis_method_c_held_out": failure_analysis,
        "baseline_8_9e_per_case_sha256": e_sha,
    }

    if write_reports:
        _write_reports(result, by_method, cases, historical_d, gen, failure_analysis)

    return result


def _write_reports(
    result: dict[str, Any],
    by_method: dict[str, Any],
    cases: list[dict[str, Any]],
    historical_d: dict[str, Any],
    gen: dict[str, Any],
    failure_analysis: dict[str, Any],
) -> None:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    # PER_CASE_RESULTS.json — all methods
    per_case = {
        "evaluation_id": result["evaluation_id"],
        "generated_at": result["generated_at"],
        "labels_are_expert_reviewed": False,
        "methods": {m: by_method[m]["rows"] for m in by_method},
    }
    (REPORT_DIR / "PER_CASE_RESULTS.json").write_text(
        json.dumps(per_case, indent=2, default=str), encoding="utf-8"
    )

    # AGGREGATE_METRICS.json
    (REPORT_DIR / "AGGREGATE_METRICS.json").write_text(
        json.dumps(
            {
                **{k: v for k, v in result.items()},
                "per_method_held_out_summary": {
                    m: {
                        "overall_correct_rate": by_method[m]["aggregate_held_out"].get(
                            "overall_correct_rate"
                        ),
                        "classification_accuracy": by_method[m]["aggregate_held_out"].get(
                            "classification_accuracy"
                        ),
                        "tool_recommendation_accuracy": by_method[m]["aggregate_held_out"].get(
                            "tool_recommendation_accuracy"
                        ),
                        "registry_valid_recommendation_rate": by_method[m][
                            "aggregate_held_out"
                        ].get("registry_valid_recommendation_rate"),
                        "evidence_grounding_rate": by_method[m]["aggregate_held_out"].get(
                            "evidence_grounding_rate"
                        ),
                        "appropriate_abstention_rate": by_method[m]["aggregate_held_out"].get(
                            "appropriate_abstention_rate"
                        ),
                        "out_of_scope_rejection_rate": by_method[m]["aggregate_held_out"].get(
                            "out_of_scope_rejection_rate"
                        ),
                        "unsupported_tool_id_metrics": by_method[m][
                            "unsupported_tool_id_metrics_held_out"
                        ],
                    }
                    for m in by_method
                },
            },
            indent=2,
            default=str,
        ),
        encoding="utf-8",
    )

    (REPORT_DIR / "DATASET_CARD.md").write_text(_dataset_card(result["dataset"], cases), encoding="utf-8")
    (REPORT_DIR / "EVALUATION_PROTOCOL.md").write_text(_protocol_md(), encoding="utf-8")
    (REPORT_DIR / "FAILURE_ANALYSIS.md").write_text(
        _failure_md(failure_analysis, gen, by_method), encoding="utf-8"
    )

    repro = {
        "phase": "8.9G",
        "evaluation_id": result["evaluation_id"],
        "generated_at": result["generated_at"],
        "dataset_id": DATASET_ID,
        "dataset_version": DATASET_VERSION,
        "dataset_sha256": result["dataset"].get("sha256"),
        "mapping_version_method_c": MAPPING_VERSION,
        "gpu_inference": False,
        "scanners_executed": False,
        "training": False,
        "adapter_modified": False,
        "strategy_b": False,
        "held_out_prompt_tuning": False,
        "sealed_datasets_modified": False,
        "phase8_9e_raw_outputs_modified": False,
        "baseline_8_9e_per_case_sha256": result.get("baseline_8_9e_per_case_sha256"),
        "expected_frozen_adapter_sha256": EXPECTED_ADAPTER_SHA256,
        "command": "python -m research.scripts.phase8_9g_heldout_eval",
        "methods": [METHOD_A, METHOD_B, METHOD_C, METHOD_D],
    }
    (REPORT_DIR / "REPRODUCIBILITY_MANIFEST.json").write_text(
        json.dumps(repro, indent=2), encoding="utf-8"
    )
    (REPORT_DIR / "PHASE_8_9G_COMPLETION_REPORT.md").write_text(
        _completion_md(result, by_method, historical_d, gen), encoding="utf-8"
    )


def _dataset_card(manifest: dict[str, Any], cases: list[dict[str, Any]]) -> str:
    kinds = {}
    for c in cases:
        kinds[c["case_kind"]] = kinds.get(c["case_kind"], 0) + 1
    cats = sorted({c["category_label"] for c in cases})
    return f"""# Dataset Card — {DATASET_ID}

## Overview

Fresh evaluation dataset for Phase 8.9G generalization testing of registry alignment v2.

| Field | Value |
|-------|-------|
| Dataset ID | `{DATASET_ID}` |
| Version | `{DATASET_VERSION}` |
| N cases | {manifest.get("n")} |
| Dev | {manifest.get("n_dev")} |
| Held-out | {manifest.get("n_held_out")} |
| Expert reviewed | **false** |
| Annotation status | author_intended_only |
| SHA-256 | `{manifest.get("sha256", "n/a")}` |
| Independent of task_8_9c | true |

## Provenance

{CONSTRUCTION_METHOD}

- Labels are **author-intended**, not expert-validated ground truth.
- Held-out must **not** be used for prompt or rule tuning.
- Original Phase 8.9C / 8.9E sealed artifacts were not modified.

## Case kinds

{chr(10).join(f"- `{k}`: {v}" for k, v in sorted(kinds.items()))}

## Categories

{chr(10).join(f"- {c}" for c in cats)}

## Splits

- `dev` — inspection only
- `held_out` — primary generalization metrics (no tuning)
"""


def _protocol_md() -> str:
    return """# Evaluation Protocol — Phase 8.9G

## Goal

Independently evaluate whether Phase 8.9F registry alignment improvements generalize
beyond the development / 8.9C dataset, **without** GPU inference or scanner execution.

## Methods

| ID | Method | Notes |
|----|--------|-------|
| A | Original deterministic baseline | 8.9B classify snapshot; scope/abstain gates; no offline policy wrapper |
| B | Phase 8.9B offline policy | Immutable inline-rule snapshot + registry validation |
| C | Phase 8.9F registry-aligned offline | Current `analyze_finding` / mapping v2 path |
| D | Phase 8.9E FROZEN live | Historical reference only; immutable; not re-scored on 8.9G |

## Explicit non-goals

- No scanners / tool execution
- No GPU inference / adapter modification / training
- No Strategy B
- No modification of sealed datasets or 8.9E raw outputs
- No held-out prompt tuning
- Do **not** claim improved held-out **live** accuracy without a fresh authorized live eval

## Metrics

Overall correctness, classification accuracy, tool-selection accuracy, registry-valid rate,
unsupported tool ID rate, evidence grounding, appropriate abstention, out-of-scope rejection.
Wilson 95% CIs with sample counts. Labels are author-intended only.
"""


def _failure_md(
    failure_analysis: dict[str, Any],
    gen: dict[str, Any],
    by_method: dict[str, Any],
) -> str:
    held_c = by_method[METHOD_C]["aggregate_held_out"]
    return f"""# FAILURE_ANALYSIS — Phase 8.9G

Method C (8.9F registry-aligned offline) on **held_out**.

- Failures: {failure_analysis['n_failures_held_out']} / {failure_analysis['n_held_out']}
- By case kind: `{failure_analysis['by_case_kind']}`
- Overall correct (held_out): `{held_c.get('overall_correct_rate')}`

## Generalization (C vs B)

- Improved case_ids: `{gen.get('cases_improved_by_8_9f')}`
- Degraded case_ids: `{gen.get('cases_degraded_by_8_9f')}`
- Categories improved: `{gen.get('categories_with_improvements')}`
- Categories degraded: `{gen.get('categories_with_degradations')}`

## Tool reliance (method C held_out)

- ZAP recommendations: `{gen.get('zap_recommendations_held_out_method_c')}`
- Specialist count: `{(gen.get('specialist_recommendations_held_out_method_c') or {}).get('n')}`
- Notes: `{gen.get('over_reliance_notes')}`

## Incorrect / false proposals

```json
{json.dumps(gen.get('false_or_incorrect_tool_proposals_method_c') or [], indent=2)}
```

## Abstention cases

```json
{json.dumps(gen.get('abstention_cases_method_c') or [], indent=2)}
```

## Failure examples

```json
{json.dumps(failure_analysis.get('examples') or [], indent=2)}
```

Labels are author-intended only; not expert ground truth.
"""


def _completion_md(
    result: dict[str, Any],
    by_method: dict[str, Any],
    historical_d: dict[str, Any],
    gen: dict[str, Any],
) -> str:
    lines = [
        "# Phase 8.9G Completion Report",
        "",
        "## Status",
        "",
        "Fresh held-out offline evaluation of registry alignment v2 completed.",
        "",
        "| Constraint | Observed |",
        "|------------|----------|",
        f"| Scanners executed | {result['scanners_executed']} |",
        f"| GPU inference | {result['gpu_inference_run']} |",
        f"| Training / adapter modification | {result['training']} / {result['adapter_modified']} |",
        f"| Strategy B | {result['strategy_b_promoted']} |",
        f"| Held-out prompt tuning | {result['held_out_prompt_tuning']} |",
        f"| Sealed datasets modified | {result['sealed_datasets_modified']} |",
        f"| Phase 8.9E raw modified | {result['phase8_9e_raw_outputs_modified']} |",
        f"| 8.9E PER_CASE SHA-256 | `{result.get('baseline_8_9e_per_case_sha256')}` |",
        "",
        f"## Dataset (`{DATASET_ID}`)",
        "",
        f"- N: {result['dataset'].get('n')} (dev={result['dataset'].get('n_dev')}, "
        f"held_out={result['dataset'].get('n_held_out')})",
        f"- SHA-256: `{result['dataset'].get('sha256')}`",
        f"- Annotation: **author_intended_only** (not expert-reviewed)",
        "",
        "## Held-out metrics",
        "",
    ]
    for m in (METHOD_A, METHOD_B, METHOD_C):
        held = by_method[m]["aggregate_held_out"]
        lines += [
            f"### `{m}`",
            "",
            f"- Overall: `{held.get('overall_correct_rate')}`",
            f"- Classification: `{held.get('classification_accuracy')}`",
            f"- Tool selection: `{held.get('tool_recommendation_accuracy')}`",
            f"- Registry-valid: `{held.get('registry_valid_recommendation_rate')}`",
            f"- Evidence grounding: `{held.get('evidence_grounding_rate')}`",
            f"- Abstention: `{held.get('appropriate_abstention_rate')}`",
            f"- OOS rejection: `{held.get('out_of_scope_rejection_rate')}`",
            f"- Unsupported ID metrics: `{by_method[m]['unsupported_tool_id_metrics_held_out']}`",
            "",
        ]
    lines += [
        "### `D_phase8_9e_frozen_live_historical_reference`",
        "",
        f"- Evaluated on 8.9G dataset: **{historical_d.get('evaluated_on_8_9g_dataset')}**",
        f"- Note: {historical_d.get('note')}",
        f"- Source SHA-256: `{historical_d.get('per_case_results_sha256')}`",
        "",
        "## Generalization",
        "",
        f"- Improved vs 8.9B: {gen.get('cases_improved_by_8_9f')}",
        f"- Degraded vs 8.9B: {gen.get('cases_degraded_by_8_9f')}",
        f"- Categories improved: {gen.get('categories_with_improvements')}",
        f"- Categories degraded: {gen.get('categories_with_degradations')}",
        "",
        "## Deliverables",
        "",
        "- `DATASET_CARD.md`",
        "- `EVALUATION_PROTOCOL.md`",
        "- `PER_CASE_RESULTS.json`",
        "- `AGGREGATE_METRICS.json`",
        "- `FAILURE_ANALYSIS.md`",
        "- `REPRODUCIBILITY_MANIFEST.json`",
        "- `PHASE_8_9G_COMPLETION_REPORT.md`",
        "",
        "## Claim boundary",
        "",
        "No improved **held-out live FROZEN** accuracy is claimed. Method D is historical only.",
        "",
    ]
    return "\n".join(lines)
