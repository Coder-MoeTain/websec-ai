"""Phase 11 methodology audit — separate tool-selection claims from detection quality.

Lab only. Scores stay provisional. Findings are never marked CONFIRMED.
production_ready stays false. Human GT adjudication is not performed here.
"""

from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets/reports/phase8/task_11_recheck/methodology"
AGENT_DIR = (
    ROOT
    / "datasets/reports/phase8/task_10_3_cc_agentic"
    / "sess_sess_live_35481b2e8170486d"
)
SCAN_DIR = ROOT / "datasets/reports/phase8/task_11_recheck/scanner_only_live"
GT_PATH = ROOT / "datasets/reports/phase8/task_12_ground_truth/GROUND_TRUTH.jsonl"
A05_SPECIAL = (
    "cookie",
    "secure",
    "httponly",
    "x-frame",
    "csp",
    "misconfiguration",
    "security header",
    "missing",
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _findings(path: Path) -> list[dict[str, Any]]:
    rows = list((_load(path).get("findings") or []))
    return [f for f in rows if f.get("detection_type") != "execution_record"]


def _alert_id(finding: dict[str, Any]) -> str:
    details = finding.get("details") or {}
    nested = details.get("details") if isinstance(details.get("details"), dict) else {}
    return str(
        finding.get("scanner_alert_id")
        or details.get("scanner_alert_id")
        or nested.get("scanner_alert_id")
        or ""
    )


def _content_key(finding: dict[str, Any]) -> str:
    alert = _alert_id(finding)
    if alert:
        return f"{finding.get('tool_id')}|{alert}"
    return "|".join(
        [
            str(finding.get("tool_id") or ""),
            str(finding.get("title") or ""),
            str(finding.get("endpoint") or finding.get("target") or ""),
        ]
    )


def _blob(finding: dict[str, Any]) -> str:
    from research.phase8_agent_v1.gt_alignment import _blob as gt_blob

    return gt_blob(finding)


def _rationale(finding: dict[str, Any], gt_rows: list[dict[str, Any]]) -> dict[str, Any]:
    blob = _blob(finding)
    matches: list[dict[str, Any]] = []
    for gt in gt_rows:
        keywords = [k.lower() for k in (gt.get("match_keywords") or [])]
        endpoints = [e.lower() for e in (gt.get("endpoints") or [])]
        hit_keywords = [k for k in keywords if k in blob]
        hit_endpoints = [e for e in endpoints if e in blob]
        a05_tokens = [x for x in A05_SPECIAL if x in blob] if gt.get("owasp_id") == "A05" else []
        matched = bool(hit_keywords or hit_endpoints or a05_tokens)
        if not matched:
            continue
        reasons = []
        if hit_keywords:
            reasons.append({"rule": "keyword", "hits": hit_keywords})
        if hit_endpoints:
            reasons.append({"rule": "endpoint_substring", "hits": hit_endpoints})
        if a05_tokens and not hit_keywords:
            reasons.append({"rule": "a05_special_token", "hits": a05_tokens})
        elif a05_tokens:
            reasons.append({"rule": "a05_special_token", "hits": a05_tokens})
        matches.append(
            {
                "gt_id": gt["gt_id"],
                "in_scope_for_passive_agent": bool(gt.get("in_scope_for_passive_agent")),
                "reasons": reasons,
                "matched_without_a05_special": bool(hit_keywords or hit_endpoints),
                "a05_only_because_missing": a05_tokens == ["missing"] and not hit_keywords and not hit_endpoints,
            }
        )
    unmatched_non_port = (not matches) and finding.get("detection_type") != "open_port"
    return {
        "finding_id": finding.get("finding_id"),
        "tool_id": finding.get("tool_id"),
        "detection_type": finding.get("detection_type"),
        "title": finding.get("title"),
        "endpoint": finding.get("endpoint") or finding.get("target"),
        "scanner_alert_id": _alert_id(finding),
        "verification_status": finding.get("verification_status"),
        "matched_gt_ids": [m["gt_id"] for m in matches],
        "matches": matches,
        "counts_as_fp_if_unmatched": unmatched_non_port,
        "open_port_excluded_from_fp": finding.get("detection_type") == "open_port" and not matches,
    }


def _events(path: Path) -> list[dict[str, Any]]:
    data = _load(path)
    if isinstance(data, list):
        return data
    return list(data.get("events") or data.get("stream") or [])


def _decisions(path: Path) -> list[dict[str, Any]]:
    out = []
    pending_decision: dict[str, Any] | None = None
    for ev in _events(path):
        et = ev.get("event_type")
        payload = ev.get("payload") or {}
        if et == "model.decision":
            pending_decision = {
                "decision_id": payload.get("decision_id"),
                "attribution": payload.get("attribution"),
                "tool_id": payload.get("tool_id"),
                "gpu_inference": payload.get("gpu_inference"),
                "raw_output_ref": payload.get("raw_output_ref"),
                "latency_ms": payload.get("latency_ms"),
                "model_identity": payload.get("model_identity"),
            }
        elif et == "proposal.created" and pending_decision:
            provenance = payload.get("provenance") or {}
            out.append(
                {
                    **pending_decision,
                    "proposal_id": payload.get("proposal_id"),
                    "executed_arguments": payload.get("arguments"),
                    "rationale": payload.get("rationale"),
                    "raw_output_preview": provenance.get("raw_output_preview"),
                    "parsed_decision": provenance.get("parsed_decision"),
                    "raw_source": provenance.get("raw_source"),
                }
            )
            pending_decision = None
    return out


def _observations(obs_root: Path) -> list[dict[str, Any]]:
    rows = []
    for path in sorted(obs_root.rglob("obs_*.json")):
        row = _load(path)
        nd = row.get("normalized_data") or {}
        rows.append(
            {
                "observation_id": row.get("observation_id"),
                "tool_id": row.get("tool_id"),
                "observation_type": row.get("observation_type"),
                "artifact_sha256": row.get("artifact_sha256"),
                "request_hash": (row.get("provenance") or {}).get("request_hash"),
                "classification": nd.get("classification"),
                "exit_code": nd.get("exit_code"),
                "stdout_bytes": nd.get("stdout_bytes"),
                "duration_ms": nd.get("duration_ms"),
                "path": str(path.relative_to(ROOT)).replace("\\", "/"),
            }
        )
    return rows


def _raw_model(agent_dir: Path) -> list[dict[str, Any]]:
    rows = []
    raw_dir = agent_dir / "obs" / "model_raw"
    for path in sorted(raw_dir.glob("raw_model_*.txt")):
        text = path.read_text(encoding="utf-8")
        parsed = None
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
        rows.append(
            {
                "ref": path.stem,
                "sha256": _sha256(path),
                "parsed": parsed,
            }
        )
    return rows


def main() -> int:
    from research.phase8_agent_v1.gt_alignment import load_ground_truth, score_findings_against_gt

    OUT.mkdir(parents=True, exist_ok=True)
    gt = load_ground_truth(GT_PATH)
    agent_findings = _findings(AGENT_DIR / "NORMALIZED_FINDINGS.json")
    scan_findings = _findings(SCAN_DIR / "NORMALIZED_FINDINGS.json")

    agent_ids = {f.get("finding_id") for f in agent_findings}
    scan_ids = {f.get("finding_id") for f in scan_findings}
    agent_by_key = {_content_key(f): f for f in agent_findings}
    scan_by_key = {_content_key(f): f for f in scan_findings}
    shared_keys = sorted(set(agent_by_key) & set(scan_by_key))
    only_agent = sorted(set(agent_by_key) - set(scan_by_key))
    only_scan = sorted(set(scan_by_key) - set(agent_by_key))

    pairwise = []
    for key in shared_keys:
        a = agent_by_key[key]
        s = scan_by_key[key]
        pairwise.append(
            {
                "content_key": key,
                "agent_finding_id": a.get("finding_id"),
                "scanner_finding_id": s.get("finding_id"),
                "tool_id": a.get("tool_id"),
                "title": a.get("title"),
                "agent_endpoint": a.get("endpoint") or a.get("target"),
                "scanner_endpoint": s.get("endpoint") or s.get("target"),
                "endpoint_equal": (a.get("endpoint") or a.get("target"))
                == (s.get("endpoint") or s.get("target")),
                "title_equal": a.get("title") == s.get("title"),
            }
        )

    id_diff = {
        "agent_finding_ids": sorted(agent_ids),
        "scanner_finding_ids": sorted(scan_ids),
        "id_intersection": sorted(agent_ids & scan_ids),
        "n_agent": len(agent_findings),
        "n_scanner": len(scan_findings),
        "n_id_overlap": len(agent_ids & scan_ids),
        "content_key": "tool_id|scanner_alert_id, else tool_id|title|endpoint",
        "n_shared_content_keys": len(shared_keys),
        "n_agent_only_content_keys": len(only_agent),
        "n_scanner_only_content_keys": len(only_scan),
        "agent_only_content_keys": only_agent,
        "scanner_only_content_keys": only_scan,
        "pairwise_shared": pairwise,
        "title_multiset_equal": Counter(
            (f.get("tool_id"), f.get("title")) for f in agent_findings
        )
        == Counter((f.get("tool_id"), f.get("title")) for f in scan_findings),
    }
    (OUT / "FINDING_PAIRWISE_DIFF.json").write_text(
        json.dumps(id_diff, indent=2), encoding="utf-8"
    )

    agent_rationale = [_rationale(f, gt) for f in agent_findings]
    scan_rationale = [_rationale(f, gt) for f in scan_findings]
    a05_agent = [
        r
        for r in agent_rationale
        if any(m["gt_id"] == "vs_a05_misconfig" for m in r["matches"])
    ]
    a05_rule_audit = {
        "rule_source": "research/phase8_agent_v1/gt_alignment.py match_finding_to_gt",
        "a05_special_tokens": list(A05_SPECIAL),
        "note": (
            "A05 matches if any special token appears in the finding blob, "
            "even when GT keywords/endpoints do not hit. Token 'missing' is broad."
        ),
        "agent_a05_matches": [
            {
                "finding_id": r["finding_id"],
                "title": r["title"],
                "a05": next(m for m in r["matches"] if m["gt_id"] == "vs_a05_misconfig"),
            }
            for r in a05_agent
        ],
        "n_agent_a05": len(a05_agent),
        "n_agent_a05_only_via_special": sum(
            1
            for r in a05_agent
            if not next(m for m in r["matches"] if m["gt_id"] == "vs_a05_misconfig")[
                "matched_without_a05_special"
            ]
        ),
        "n_agent_a05_only_because_missing": sum(
            1
            for r in a05_agent
            if next(m for m in r["matches"] if m["gt_id"] == "vs_a05_misconfig")[
                "a05_only_because_missing"
            ]
        ),
        "sqli_endpoint_note": (
            "vs_a03_sqli lists endpoint '/products'. The ZAP XSS alert URL "
            "contains '/products?category=books', so endpoint substring matching "
            "links that XSS title to vs_a03_sqli."
        ),
    }
    rationale_pack = {
        "scoring_status": "provisional",
        "human_gt_adjudication": False,
        "matcher": "keyword_endpoint_heuristic",
        "agent_assisted": agent_rationale,
        "scanner_only": scan_rationale,
        "a05_rule_audit": a05_rule_audit,
    }
    (OUT / "GT_MATCH_RATIONALE.json").write_text(
        json.dumps(rationale_pack, indent=2), encoding="utf-8"
    )

    agent_decisions = _decisions(AGENT_DIR / "CC_EVENT_STREAM.json")
    scan_decisions = _decisions(SCAN_DIR / "CC_EVENT_STREAM.json")
    raw_model = _raw_model(AGENT_DIR)
    agent_obs = _observations(AGENT_DIR / "obs" / "assessments")
    scan_obs = _observations(SCAN_DIR / "obs" / "assessments")
    obs_by_tool_agent = {r["tool_id"]: r for r in agent_obs}
    obs_by_tool_scan = {r["tool_id"]: r for r in scan_obs}
    observation_diff = []
    for tool in ["nmap_scan", "zap_passive_or_active", "nuclei_scan"]:
        a = obs_by_tool_agent.get(tool) or {}
        s = obs_by_tool_scan.get(tool) or {}
        observation_diff.append(
            {
                "tool_id": tool,
                "agent_observation_id": a.get("observation_id"),
                "scanner_observation_id": s.get("observation_id"),
                "agent_artifact_sha256": a.get("artifact_sha256"),
                "scanner_artifact_sha256": s.get("artifact_sha256"),
                "artifact_sha256_equal": a.get("artifact_sha256") == s.get("artifact_sha256"),
                "agent_request_hash": a.get("request_hash"),
                "scanner_request_hash": s.get("request_hash"),
                "request_hash_equal": a.get("request_hash") == s.get("request_hash"),
                "agent_stdout_bytes": a.get("stdout_bytes"),
                "scanner_stdout_bytes": s.get("stdout_bytes"),
                "agent_classification": a.get("classification"),
                "scanner_classification": s.get("classification"),
            }
        )

    model_vs_exec = []
    raw_by_ref = {r["ref"]: r for r in raw_model}
    for dec in agent_decisions:
        raw = raw_by_ref.get(dec.get("raw_output_ref") or "") or {}
        parsed_raw = raw.get("parsed") or {}
        model_vs_exec.append(
            {
                "decision_id": dec.get("decision_id"),
                "attribution": dec.get("attribution"),
                "tool_id": dec.get("tool_id"),
                "gpu_inference": dec.get("gpu_inference"),
                "raw_output_ref": dec.get("raw_output_ref"),
                "model_raw_arguments": parsed_raw.get("next_tool_arguments")
                or parsed_raw.get("tool_arguments"),
                "parsed_executed_arguments": (dec.get("parsed_decision") or {}).get("arguments"),
                "proposal_arguments": dec.get("executed_arguments"),
                "model_rationale": parsed_raw.get("rationale") or dec.get("rationale"),
            }
        )

    tool_selection = {
        "agent_assisted": {
            "n_model_selected": sum(
                1 for d in agent_decisions if d.get("attribution") == "MODEL_SELECTED"
            ),
            "n_deterministic_fallback": sum(
                1 for d in agent_decisions if d.get("attribution") == "DETERMINISTIC_FALLBACK"
            ),
            "tool_order": [d.get("tool_id") for d in agent_decisions],
            "decisions": model_vs_exec,
        },
        "scanner_only": {
            "n_model_selected": sum(
                1 for d in scan_decisions if d.get("attribution") == "MODEL_SELECTED"
            ),
            "n_deterministic_fallback": sum(
                1 for d in scan_decisions if d.get("attribution") == "DETERMINISTIC_FALLBACK"
            ),
            "tool_order": [d.get("tool_id") for d in scan_decisions],
            "decisions": scan_decisions,
        },
        "same_executed_tool_order": [d.get("tool_id") for d in agent_decisions]
        == [d.get("tool_id") for d in scan_decisions],
        "same_executed_arguments": [d.get("executed_arguments") for d in agent_decisions]
        == [d.get("executed_arguments") for d in scan_decisions],
        "observation_diff": observation_diff,
        "raw_model_outputs": raw_model,
    }
    (OUT / "TOOL_SELECTION_AND_OBSERVATIONS.json").write_text(
        json.dumps(tool_selection, indent=2, default=str), encoding="utf-8"
    )

    agent_ver = _load(AGENT_DIR / "VERIFICATION.json")
    scan_ver = _load(SCAN_DIR / "VERIFICATION.json")
    agent_scores = score_findings_against_gt(agent_findings, gt)
    scan_scores = score_findings_against_gt(scan_findings, gt)

    # Blinded packet: opaque ids, no arm labels. Mapping stored separately.
    blinded_items = []
    mapping = []
    combined = [("agent_assisted", f) for f in agent_findings] + [
        ("scanner_only", f) for f in scan_findings
    ]
    combined.sort(key=lambda pair: hashlib.sha256(_content_key(pair[1]).encode()).hexdigest() + pair[0])
    for idx, (arm, finding) in enumerate(combined, start=1):
        opaque = f"review_{idx:03d}"
        blinded_items.append(
            {
                "review_id": opaque,
                "tool_id": finding.get("tool_id"),
                "detection_type": finding.get("detection_type"),
                "title": finding.get("title"),
                "endpoint": finding.get("endpoint") or finding.get("target"),
                "severity": finding.get("severity"),
                "verification_status": finding.get("verification_status"),
            }
        )
        mapping.append(
            {
                "review_id": opaque,
                "arm": arm,
                "finding_id": finding.get("finding_id"),
                "content_key": _content_key(finding),
            }
        )
    (OUT / "BLINDED_REVIEW_PACKET.json").write_text(
        json.dumps(
            {
                "status": "awaiting_blinded_human_review",
                "n_items": len(blinded_items),
                "instructions": (
                    "Reviewers score finding quality without arm labels. "
                    "Do not treat this packet as completed adjudication."
                ),
                "items": blinded_items,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (OUT / "BLINDED_REVIEW_MAPPING.json").write_text(
        json.dumps(
            {
                "status": "sealed_until_review_complete",
                "mapping": mapping,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    claims = {
        "schema_version": "websec_phase11_methodology_audit_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "lab": "http://127.0.0.1:3000",
        "scoring_status": "provisional",
        "human_gt_adjudication": False,
        "human_finding_quality_review": False,
        "claims": {
            "model_participated_in_tool_selection": True,
            "agent_assisted_detection_quality_improved": False,
            "tool_selection_and_detection_quality_are_separate_claims": True,
        },
        "separate_measurements": {
            "tool_selection": {
                "agent_model_selected": tool_selection["agent_assisted"]["n_model_selected"],
                "scanner_model_selected": tool_selection["scanner_only"]["n_model_selected"],
                "same_executed_tool_order": tool_selection["same_executed_tool_order"],
                "same_executed_arguments": tool_selection["same_executed_arguments"],
                "note": (
                    "The frozen model selected nmap, ZAP, then Nuclei. "
                    "Executed arguments matched the scanner-only fallback after policy rewrite."
                ),
            },
            "evidence_completeness": {
                "agent_observations": len(agent_obs),
                "scanner_observations": len(scan_obs),
                "agent_real_lab": all(
                    r.get("classification") == "REAL_LAB_EXECUTION" for r in agent_obs
                ),
                "scanner_real_lab": all(
                    r.get("classification") == "REAL_LAB_EXECUTION" for r in scan_obs
                ),
            },
            "duplicate_reduction": {
                "agent_n_input": agent_ver.get("n_input"),
                "agent_n_verified_rows": agent_ver.get("n_verified_rows"),
                "agent_n_duplicates": agent_ver.get("n_duplicates"),
                "scanner_n_input": scan_ver.get("n_input"),
                "scanner_n_verified_rows": scan_ver.get("n_verified_rows"),
                "scanner_n_duplicates": scan_ver.get("n_duplicates"),
                "duplicate_counts_equal": agent_ver.get("n_duplicates")
                == scan_ver.get("n_duplicates"),
            },
            "detection_quality_provisional": {
                "scanner_only": {
                    "precision": scan_scores.get("precision"),
                    "recall": scan_scores.get("recall"),
                    "f1": scan_scores.get("f1"),
                    "tp": scan_scores.get("tp"),
                    "fp": scan_scores.get("fp"),
                    "fn": scan_scores.get("fn"),
                },
                "agent_assisted": {
                    "precision": agent_scores.get("precision"),
                    "recall": agent_scores.get("recall"),
                    "f1": agent_scores.get("f1"),
                    "tp": agent_scores.get("tp"),
                    "fp": agent_scores.get("fp"),
                    "fn": agent_scores.get("fn"),
                },
                "f1_delta_agent_minus_scanner": round(
                    float(agent_scores.get("f1") or 0) - float(scan_scores.get("f1") or 0),
                    4,
                ),
                "sample_size": {
                    "tp_plus_fp": int(agent_scores.get("tp") or 0)
                    + int(agent_scores.get("fp") or 0),
                    "scoped_gt_positives": 2,
                    "n_findings_per_arm": 25,
                    "general_performance_estimate": False,
                },
            },
        },
        "finding_diff_summary": {
            "n_id_overlap": id_diff["n_id_overlap"],
            "n_shared_content_keys": id_diff["n_shared_content_keys"],
            "title_multiset_equal": id_diff["title_multiset_equal"],
        },
        "honesty": {
            "production_ready": False,
            "any_finding_confirmed": False,
            "independent_expert_validation_claimed": False,
            "human_kappa": None,
            "model_retrained": False,
        },
        "sources": {
            "agent_findings_sha256": _sha256(AGENT_DIR / "NORMALIZED_FINDINGS.json"),
            "scanner_findings_sha256": _sha256(SCAN_DIR / "NORMALIZED_FINDINGS.json"),
            "gt_sha256": _sha256(GT_PATH),
        },
    }
    (OUT / "PHASE_11_METHODOLOGY_AUDIT.json").write_text(
        json.dumps(claims, indent=2), encoding="utf-8"
    )
    (OUT / "PHASE_11_METHODOLOGY_AUDIT.md").write_text(
        f"""# Phase 11 methodology audit

Scoring status: provisional. Human GT adjudication: not done.

## Separate claims

- Model participated in tool selection: true (`MODEL_SELECTED` = {tool_selection['agent_assisted']['n_model_selected']}).
- Agent-assisted detection quality improved: false (provisional F1 delta {claims['separate_measurements']['detection_quality_provisional']['f1_delta_agent_minus_scanner']}).
- Tool selection and detection quality are separate claims.

## Sample size

TP+FP = {claims['separate_measurements']['detection_quality_provisional']['sample_size']['tp_plus_fp']}. Scoped GT positives = 2. F1 is not a general performance estimate.

## Finding diff

Finding ID overlap: {id_diff['n_id_overlap']}. Shared content keys: {id_diff['n_shared_content_keys']}. Title multiset equal: {id_diff['title_multiset_equal']}.

## Honesty

production_ready: false  
CONFIRMED findings: none  
Blinded human review: packet prepared, review not completed  
Model retrained: false
""",
        encoding="utf-8",
    )
    print(
        json.dumps(
            {
                "ok": True,
                "out": str(OUT),
                "id_overlap": id_diff["n_id_overlap"],
                "shared_content_keys": id_diff["n_shared_content_keys"],
                "same_executed_arguments": tool_selection["same_executed_arguments"],
                "f1_delta": claims["separate_measurements"]["detection_quality_provisional"][
                    "f1_delta_agent_minus_scanner"
                ],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
