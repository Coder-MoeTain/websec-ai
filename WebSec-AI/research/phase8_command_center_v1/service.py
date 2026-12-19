"""Read-only loaders for Phase 8 pilot + Task 8.6 artifacts."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from src.paths import ROOT

PILOT = ROOT / "datasets" / "reports" / "phase8" / "real_autonomous_pilot"
TASK86 = ROOT / "datasets" / "reports" / "phase8" / "task_8_6"
# Mutable CC runtime overlay — does not rewrite sealed/pilot packs
CC_RUNTIME = ROOT / "datasets" / "reports" / "phase8" / "command_center_runtime"
DELETED_FINDINGS_PATH = CC_RUNTIME / "deleted_findings.json"
ADAPTER_SHA = "51aec887b9812e5b5b43f0578a839405ca29980c8b84f78bce9245d3a22b7ace"

TOOL_CATALOG = [
    {"tool_id": "nmap_scan", "name": "Nmap", "ui_key": "nmap"},
    {"tool_id": "zap_passive_or_active", "name": "OWASP ZAP", "ui_key": "zap"},
    {"tool_id": "nuclei_scan", "name": "Nuclei", "ui_key": "nuclei"},
    {"tool_id": "nikto_scan", "name": "Nikto", "ui_key": "nikto"},
    {"tool_id": "lynis_audit", "name": "Lynis", "ui_key": "lynis"},
    {"tool_id": "prowler_scan", "name": "Prowler", "ui_key": "prowler"},
]


def _read_json(path: Path) -> Any:
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def _finding_ids_of(row: dict[str, Any]) -> set[str]:
    ids: set[str] = set()
    for key in (
        "normalized_finding_id",
        "original_finding_id",
        "finding_id",
        "id",
        "candidate_id",
    ):
        val = row.get(key)
        if val is not None and str(val).strip():
            ids.add(str(val).strip())
    return ids


def load_deleted_finding_ids() -> set[str]:
    raw = _read_json(DELETED_FINDINGS_PATH) or {}
    ids = raw.get("deleted_ids") if isinstance(raw, dict) else []
    return {str(x).strip() for x in (ids or []) if str(x).strip()}


def delete_finding(finding_id: str, *, operator_id: str = "command_center") -> dict[str, Any]:
    """Soft-delete a finding from Command Center views (does not rewrite pilot packs)."""
    fid = str(finding_id or "").strip()
    if not fid:
        return {"ok": False, "error": "finding_id_required"}
    deleted = load_deleted_finding_ids()
    if fid in deleted:
        return {
            "ok": True,
            "finding_id": fid,
            "already_deleted": True,
            "n_deleted": len(deleted),
        }
    deleted.add(fid)
    _write_json(
        DELETED_FINDINGS_PATH,
        {
            "schema_version": "websec_cc_deleted_findings_v1.0.0",
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "updated_by": operator_id,
            "deleted_ids": sorted(deleted),
            "note": "UI soft-delete overlay; sealed pilot/task_8_6 JSON left unchanged",
        },
    )
    return {
        "ok": True,
        "finding_id": fid,
        "already_deleted": False,
        "n_deleted": len(deleted),
    }


def _filter_deleted(items: list[dict[str, Any]], deleted: set[str]) -> list[dict[str, Any]]:
    if not deleted:
        return items
    out: list[dict[str, Any]] = []
    for row in items:
        ids = _finding_ids_of(row)
        if ids & deleted:
            continue
        out.append(row)
    return out


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def _extract_json_block(md_path: Path) -> Any:
    if not md_path.exists():
        return None
    text = md_path.read_text(encoding="utf-8")
    m = re.search(r"```json\s*(\{.*?\}|\[.*?\])\s*```", text, re.S)
    if not m:
        return None
    return json.loads(m.group(1))


def inventory_from_preflight() -> dict[str, Any]:
    text = (PILOT / "preflight_and_scope.md").read_text(encoding="utf-8") if (PILOT / "preflight_and_scope.md").exists() else ""
    m = re.search(r"Inventory:\s*`(\{.*?\})`", text)
    if not m:
        return {}
    try:
        return json.loads(m.group(1))
    except json.JSONDecodeError:
        return {}


def load_manifest() -> dict[str, Any]:
    return _read_json(PILOT / "scanner_artifact_manifest.json") or {
        "assessment_id": None,
        "target": None,
        "n_executions": 0,
        "artifacts": [],
    }


def load_authorization() -> dict[str, Any]:
    auth = _extract_json_block(PILOT / "authorization_boundary_report.md") or {}
    # Historical pilot authorization — do NOT claim live session is authorized
    return {
        "source": "phase8_real_autonomous_pilot_record",
        "live_session_authorized": False,
        "note": (
            "Displayed authorization is from the completed Phase 8 pilot record. "
            "A new assessment requires separate explicit user approval."
        ),
        "recorded": auth,
        "approval_ref": auth.get("approval_ref"),
        "authorization_id": auth.get("authorization_id"),
        "approved_urls": auth.get("approved_urls") or [],
        "approved_ports": auth.get("approved_ports") or [],
        "expires_at": auth.get("expires_at"),
        "revoked": auth.get("revoked"),
    }


def tools_status(*, probe: bool = True) -> list[dict[str, Any]]:
    """Security Tools status with standardized multi-field provenance (Phase 8.9A).

    Non-invasive: optional install/version probe only. Never launches scanners.
    Installation and scope are separate — OUT_OF_SCOPE tools are not labeled NOT_INSTALLED
    solely because they are outside the web-lab target.
    """
    from research.tool_registry_v1.status import command_center_tools_status

    from research.phase8_agent_v1.local_defensive import ledger_artifacts

    inv = inventory_from_preflight()
    manifest = load_manifest()
    arts = {a["tool_id"]: a for a in manifest.get("artifacts", [])}
    arts.update(ledger_artifacts())
    findings = (_read_json(PILOT / "candidate_findings.json") or {}).get("candidates") or []
    by_scanner: dict[str, int] = {}
    for c in findings:
        s = c.get("scanner_source") or ""
        by_scanner[s] = by_scanner.get(s, 0) + 1

    rows = command_center_tools_status(
        preflight_inventory=inv,
        artifacts_by_tool=arts,
        live_authorized=False,
        probe=probe,
    )
    # Preserve ui_key for original six tools + candidate finding counts
    ui_key_by_id = {t["tool_id"]: t["ui_key"] for t in TOOL_CATALOG}
    for row in rows:
        tid = row["tool_id"]
        if tid in ui_key_by_id:
            row["ui_key"] = ui_key_by_id[tid]
        row["candidate_findings_count"] = by_scanner.get(tid, 0)
        # Prefer sealed pilot artifact mock flag when present
        if arts.get(tid) and arts[tid].get("is_mock") is not None:
            row["is_mock"] = arts[tid].get("is_mock")
    return rows


def model_status() -> dict[str, Any]:
    return {
        "base": "Qwen3.5-9B",
        "adapter": "FROZEN LoRA",
        "adapter_sha256": ADAPTER_SHA,
        "adapter_sha256_prefix": "51aec887…7ace",
        "loaded": None,  # unknown without probing GPU; UI must not invent
        "note": "UI does not start GPU inference. Loaded status comes from /health/model when available.",
        "prompt_candidate": "P2",
        "frozen": True,
    }


def assessment_snapshot() -> dict[str, Any]:
    manifest = load_manifest()
    metrics = _read_json(PILOT / "evaluation_metrics.json") or {}
    task86 = _read_json(TASK86 / "finding_metrics.json") or {}
    return {
        "assessment_id": manifest.get("assessment_id") or "asmt_phase8_real_pilot_01",
        "mode": "REPLAY_RECORDED_PILOT",
        "target_recorded": manifest.get("target") or "http://127.0.0.1:3000",
        "live_target_assumed_available": False,
        "n_executions": manifest.get("n_executions", 0),
        "tools_executed": (metrics.get("execution") or {}).get("tools_executed") or [
            a.get("tool_id") for a in manifest.get("artifacts", [])
        ],
        "candidate_findings": (metrics.get("findings") or {}).get("n_candidates")
        or task86.get("original_candidate_count"),
        "corroborated": task86.get("independently_corroborated_findings", 0),
        "confirmed": task86.get("confirmed_findings", 0),
        "human_reviewed": task86.get("human_reviewed_findings", 0),
        "progress_percent": None,
        "progress_mode": "indeterminate_or_completed",
        "status": "COMPLETED_RECORDED",
        "claims": (metrics.get("claims") or {}),
    }


def executions() -> list[dict[str, Any]]:
    return list(load_manifest().get("artifacts") or [])


def execution_by_id(execution_id: str) -> dict[str, Any] | None:
    for a in executions():
        if a.get("execution_id") == execution_id:
            return a
    return None


def raw_stdout_path(execution_id: str) -> Path | None:
    art = execution_by_id(execution_id)
    if not art:
        return None
    p = PILOT / "raw" / f"{execution_id}_{art['tool_id']}.stdout.bin"
    return p if p.exists() else None


def raw_stderr_path(execution_id: str) -> Path | None:
    art = execution_by_id(execution_id)
    if not art:
        return None
    p = PILOT / "raw" / f"{execution_id}_{art['tool_id']}.stderr.bin"
    return p if p.exists() else None


def _observation_execution_index() -> dict[str, dict[str, Any]]:
    """Map observation_id → scanner artifact/execution row from sealed pilot manifest."""
    out: dict[str, dict[str, Any]] = {}
    for art in executions():
        oid = art.get("observation_id")
        if oid:
            out[str(oid)] = art
    return out


def _matrix_by_finding_id(matrix: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for row in matrix.get("rows") or []:
        nid = row.get("normalized_finding_id")
        oid = row.get("original_finding_id")
        if nid:
            out[str(nid)] = row
        if oid:
            out[str(oid)] = row
    return out


def _na(value: Any) -> Any:
    """Preserve null/missing as NOT AVAILABLE for research UI (do not invent)."""
    if value is None or value == "":
        return "NOT AVAILABLE"
    return value


def _correlation_status(matrix_row: dict[str, Any] | None) -> str:
    if not matrix_row:
        return "NOT AVAILABLE"
    if matrix_row.get("independent_corroboration"):
        return "INDEPENDENTLY_CORROBORATED"
    if matrix_row.get("same_chain_not_independent"):
        return "SAME_CHAIN_NOT_INDEPENDENT"
    return "NOT_CORROBORATED"


def _enrich_finding_provenance(
    row: dict[str, Any],
    *,
    obs_index: dict[str, dict[str, Any]],
    matrix_index: dict[str, dict[str, Any]],
    display_state: str | None = None,
) -> dict[str, Any]:
    """Additive provenance fields for Reports; does not mutate sealed datasets."""
    enriched = dict(row)
    oid = enriched.get("observation_id")
    art = obs_index.get(str(oid)) if oid else None
    nid = str(enriched.get("normalized_finding_id") or "")
    fid = str(enriched.get("original_finding_id") or enriched.get("finding_id") or "")
    mx = matrix_index.get(nid) or matrix_index.get(fid) or {}
    scanner = (
        enriched.get("scanner")
        or enriched.get("scanner_source")
        or mx.get("scanner")
        or "NOT AVAILABLE"
    )
    state = display_state or enriched.get("state") or enriched.get("verification_status") or "CANDIDATE"
    evidence_refs = []
    for ev in mx.get("evidence") or []:
        ref = ev.get("ref")
        if ref:
            evidence_refs.append(str(ref))
    if not evidence_refs:
        if enriched.get("artifact_sha256"):
            evidence_refs.append(str(enriched["artifact_sha256"]))
        if oid:
            evidence_refs.append(str(oid))
    graph_ref = nid or fid
    if graph_ref:
        graph_ref = f"evidence_graph:finding:{graph_ref}"
    else:
        graph_ref = "NOT AVAILABLE"
    enriched.update(
        {
            "scanner_source": scanner,
            "scanner_execution_id": (art or {}).get("execution_id") or "NOT AVAILABLE",
            "original_observation_ref": oid or "NOT AVAILABLE",
            "original_artifact_ref": enriched.get("artifact_sha256")
            or (art or {}).get("artifact_sha256")
            or (art or {}).get("stdout_sha256")
            or "NOT AVAILABLE",
            "evidence_graph_ref": graph_ref,
            "evidence_refs": evidence_refs or ["NOT AVAILABLE"],
            "duplicate_correlation_status": _correlation_status(mx or None),
            "verification_status": state,
            "human_review_status": (
                "HUMAN_REVIEWED"
                if enriched.get("human_reviewed")
                else (
                    "HUMAN_REVIEW_REQUIRED"
                    if state == "HUMAN_REVIEW_REQUIRED"
                    else "NOT_REVIEWED"
                )
            ),
            "independent_corroboration": bool(mx.get("independent_corroboration"))
            if mx
            else bool(enriched.get("independent_corroboration")),
            "confirmed": False if enriched.get("confirmed") is None else bool(enriched.get("confirmed")),
            "provenance_class": (
                "INDEPENDENTLY_CORROBORATED"
                if mx.get("independent_corroboration")
                else (
                    "SCANNER_REPORTED"
                    if state in ("SCANNER_ALERT", "SCANNER_REPORTED", "CANDIDATE")
                    and not mx
                    else "CANDIDATE_FINDING"
                )
            ),
        }
    )
    # Hard rule: neither model nor scanner may author CONFIRMED
    if enriched.get("confirmed") and state != "CONFIRMED":
        enriched["confirmed"] = False
    if state == "CONFIRMED" and not enriched.get("human_reviewed"):
        # Defensive: sealed data has 0 CONFIRMED; never invent confirmed=true
        enriched["confirmed"] = False
        enriched["verification_status"] = "HUMAN_REVIEW_REQUIRED"
    return enriched


RESEARCH_DISCLAIMER = (
    "Scanner alerts and model-generated outputs are not confirmed vulnerabilities. "
    "The FROZEN model was used for upstream tool selection, not vulnerability confirmation. "
    "CONFIRMED status requires human verification."
)


def phase8_reports_pack() -> dict[str, Any]:
    """Additive Phase 8 pilot summary for Reports UI — sealed JSON only, read-only."""
    eval_m = _read_json(PILOT / "evaluation_metrics.json") or {}
    find_m = _read_json(TASK86 / "finding_metrics.json") or {}
    matrix = _read_json(TASK86 / "evidence_corroboration_matrix.json") or {}
    ts = eval_m.get("tool_selection") or {}
    model_vs = ts.get("model_vs_executed") or []
    tool_rows = []
    for row in model_vs:
        tool = row.get("actual_executed_tool")
        llm = bool(row.get("llm_selected"))
        src = row.get("selection_source")
        if tool == "nmap_scan":
            label, attribution = "Nmap", "Model-selected" if llm else "NOT model-selected"
        elif tool == "zap_passive_or_active":
            label, attribution = "OWASP ZAP", "Model-selected" if llm else "NOT model-selected"
        elif tool == "nuclei_scan":
            label, attribution = (
                "Nuclei",
                "Deterministic fallback after model schema failures; NOT model-selected",
            )
        else:
            label, attribution = str(tool or "UNKNOWN"), str(src or "NOT AVAILABLE")
        tool_rows.append(
            {
                "tool_id": tool,
                "label": label,
                "llm_selected": llm,
                "selection_source": src,
                "attribution": attribution,
            }
        )
    n_schema_ok = ts.get("n_schema_ok")
    n_schema_fail = ts.get("n_schema_fail")
    n_decisions = ts.get("n_model_decisions")
    state_counts = find_m.get("state_counts") or {}
    scanner_evidence = {
        "scanner_reported_alerts": _na(
            find_m.get("original_candidate_count")
            if find_m.get("original_candidate_count") is not None
            else (eval_m.get("findings") or {}).get("n_candidates")
        ),
        "human_review_required": _na(state_counts.get("HUMAN_REVIEW_REQUIRED")),
        "independently_corroborated": _na(
            find_m.get("independently_corroborated_findings")
            if find_m.get("independently_corroborated_findings") is not None
            else matrix.get("n_independent_corroboration")
        ),
        "confirmed_vulnerabilities": _na(
            find_m.get("confirmed_findings")
            if find_m.get("confirmed_findings") is not None
            else matrix.get("n_confirmed", 0)
        ),
        "precision": _na(find_m.get("precision")),
        "recall": _na(find_m.get("recall")),
        "sources": {
            "evaluation_metrics": str(PILOT / "evaluation_metrics.json"),
            "finding_metrics": str(TASK86 / "finding_metrics.json"),
            "evidence_corroboration_matrix": str(TASK86 / "evidence_corroboration_matrix.json"),
        },
    }
    ai_contribution = {
        "phase": "Phase 8 pilot measurements",
        "role": (
            "Upstream model-driven tool selection using candidate P2. "
            "The FROZEN model is not the author or validator of vulnerability findings."
        ),
        "tool_selection_result": "PARTIAL",
        "claims_objective_1": (eval_m.get("claims") or {}).get(
            "objective_1_correct_tool_selection", "NOT AVAILABLE"
        ),
        "full_autonomous_vuln_assessment": bool(
            (eval_m.get("claims") or {}).get("full_autonomous_vuln_assessment", False)
        ),
        "tools": tool_rows,
        "schema_valid_decisions": (
            f"{n_schema_ok}/{n_decisions}"
            if n_schema_ok is not None and n_decisions is not None
            else "NOT AVAILABLE"
        ),
        "schema_failures": (
            f"{n_schema_fail}/{n_decisions}"
            if n_schema_fail is not None and n_decisions is not None
            else "NOT AVAILABLE"
        ),
        "n_schema_ok": n_schema_ok,
        "n_schema_fail": n_schema_fail,
        "n_model_decisions": n_decisions,
        "model_confirmed_vulnerabilities": 0,
        "live_inference_on_reports": False,
        "prompt_candidate": eval_m.get("prompt") or "P2",
        "adapter_sha256": eval_m.get("adapter_sha256") or ADAPTER_SHA,
        "source": str(PILOT / "evaluation_metrics.json"),
    }
    limitations = [
        "Model-driven tool selection was partial.",
        "Nuclei was launched by deterministic fallback.",
        "3/8 model decisions failed schema validation.",
        "Live inference on Reports is OFF.",
        "Scanner alerts are not confirmed vulnerabilities.",
        "Human verification is required before CONFIRMED.",
        "Precision/recall and autonomous discovery performance are not claimed without ground-truth labels.",
    ]
    return {
        "disclaimer": RESEARCH_DISCLAIMER,
        "ai_contribution": ai_contribution,
        "scanner_evidence": scanner_evidence,
        "scanner_execution_summary": {
            "n_real_executions": (eval_m.get("execution") or {}).get("n_real_executions"),
            "tools_executed": (eval_m.get("execution") or {}).get("tools_executed") or [],
            "llm_selected_executions": (eval_m.get("execution") or {}).get(
                "llm_selected_executions"
            )
            or [],
            "deterministic_executions": (eval_m.get("execution") or {}).get(
                "deterministic_executions"
            )
            or [],
            "observation_ids": (eval_m.get("execution") or {}).get("observation_ids") or [],
            "all_non_mock": (eval_m.get("execution") or {}).get("all_non_mock"),
            "source": str(PILOT / "evaluation_metrics.json"),
        },
        "research_limitations": limitations,
        "confirmed_rule": (
            "Only the authorized human verification workflow can produce CONFIRMED. "
            "Model output and scanner output cannot set CONFIRMED."
        ),
        "status_vocabulary": [
            "SCANNER_REPORTED",
            "CANDIDATE",
            "CORROBORATED",
            "HUMAN_REVIEW_REQUIRED",
            "CONFIRMED",
        ],
    }


def _scanner_finding_items() -> list[dict[str, Any]]:
    """Flatten scanner-reported findings for recommendation analysis (read-only)."""
    bundle = findings_bundle()
    buckets = bundle.get("buckets") or {}
    items: list[dict[str, Any]] = []
    for key in ("SCANNER_REPORTED", "SCANNER_ALERT", "CANDIDATE", "HUMAN_REVIEW_REQUIRED"):
        bucket = buckets.get(key) or {}
        for row in bucket.get("items") or []:
            items.append(row)
    # Deduplicate by finding id
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for row in items:
        fid = str(
            row.get("finding_id")
            or row.get("normalized_finding_id")
            or row.get("original_finding_id")
            or ""
        )
        if not fid or fid in seen:
            continue
        seen.add(fid)
        out.append(row)
    return out


def recommendations_pack(*, auto_analyze: bool = True) -> dict[str, Any]:
    """Finding-driven tool recommendations (Phase 8.9B). Never executes tools."""
    from research.finding_recommendation_v1.recommend import recommendations_pack as _pack
    from research.phase8_command_center_v1.live_session import live_infer_gate_open

    return _pack(
        findings_items=_scanner_finding_items() if auto_analyze else None,
        auto_analyze=auto_analyze,
        allow_live_infer=live_infer_gate_open(),
    )


def analyze_finding_recommendation(
    finding_id: str,
    *,
    injected_model_response: str | None = None,
) -> dict[str, Any]:
    """Analyze one finding by id. Does not execute scanners or change authorization."""
    from research.finding_recommendation_v1.recommend import analyze_finding
    from research.phase8_command_center_v1.live_session import live_infer_gate_open

    target = None
    for row in _scanner_finding_items():
        fid = str(
            row.get("finding_id")
            or row.get("normalized_finding_id")
            or row.get("original_finding_id")
            or ""
        )
        if fid == finding_id:
            target = row
            break
    if target is None:
        return {"ok": False, "error": "finding_not_found", "finding_id": finding_id}
    rec = analyze_finding(
        target,
        allow_live_infer=live_infer_gate_open(),
        injected_model_response=injected_model_response,
        persist=True,
    )
    return {"ok": True, "recommendation": rec, "executes_tools": False}


def recommendation_select_tool(body: dict[str, Any]) -> dict[str, Any]:
    from research.finding_recommendation_v1.approval_execution import select_tool

    rid = str(body.get("recommendation_id") or "").strip()
    tool = str(body.get("selected_tool_id") or "").strip()
    operator = str(body.get("operator_id") or "").strip()
    if not rid or not tool or not operator:
        return {"ok": False, "error": "recommendation_id_selected_tool_id_operator_id_required"}
    try:
        return select_tool(
            rid,
            selected_tool_id=tool,
            operator_id=operator,
            note=str(body.get("note") or ""),
        )
    except KeyError as exc:
        return {"ok": False, "error": str(exc)}


def recommendation_approve_action(body: dict[str, Any]) -> dict[str, Any]:
    from research.finding_recommendation_v1.approval_execution import approve_action

    rid = str(body.get("recommendation_id") or "").strip()
    operator = str(body.get("operator_id") or "").strip()
    auth = body.get("authorization")
    if not rid or not operator or not isinstance(auth, dict):
        return {"ok": False, "error": "recommendation_id_operator_id_authorization_required"}
    try:
        return approve_action(
            rid,
            authorization=auth,
            operator_id=operator,
            target_url=str(body.get("target_url") or "http://127.0.0.1:3000"),
            arguments=body.get("arguments") if isinstance(body.get("arguments"), dict) else None,
        )
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"approve_failed:{exc}"}


def recommendation_execute_approved(body: dict[str, Any]) -> dict[str, Any]:
    from research.finding_recommendation_v1.approval_execution import execute_approved

    rid = str(body.get("recommendation_id") or "").strip()
    operator = str(body.get("operator_id") or "").strip()
    mode = str(body.get("mode") or "DRY_RUN").strip().upper()
    if mode not in {"DRY_RUN", "LIVE"}:
        return {"ok": False, "error": "mode_must_be_DRY_RUN_or_LIVE"}
    if not rid or not operator:
        return {"ok": False, "error": "recommendation_id_operator_id_required"}
    try:
        return execute_approved(rid, mode=mode, operator_id=operator)  # type: ignore[arg-type]
    except KeyError as exc:
        return {"ok": False, "error": str(exc)}


def findings_bundle() -> dict[str, Any]:
    pilot = _read_json(PILOT / "candidate_findings.json") or {"candidates": [], "n_candidates": 0}
    review = _read_json(TASK86 / "candidate_findings_review.json") or {}
    matrix = _read_json(TASK86 / "evidence_corroboration_matrix.json") or {}
    metrics = _read_json(TASK86 / "finding_metrics.json") or {}
    obs_index = _observation_execution_index()
    matrix_index = _matrix_by_finding_id(matrix)
    by_state: dict[str, list] = {
        "SCANNER_ALERT": [],
        "SCANNER_REPORTED": [],
        "CANDIDATE": [],
        "CORROBORATED": [],
        "HUMAN_REVIEW_REQUIRED": [],
        "CONFIRMED": [],
        "REJECTED": [],
        "INCONCLUSIVE": [],
        "EVIDENCE_UNAVAILABLE": [],
    }
    review_by_id: dict[str, dict[str, Any]] = {}
    for row in review.get("findings") or []:
        st = row.get("state") or "CANDIDATE"
        enriched = _enrich_finding_provenance(
            row, obs_index=obs_index, matrix_index=matrix_index, display_state=st
        )
        by_state.setdefault(st, []).append(enriched)
        nid = str(enriched.get("normalized_finding_id") or "")
        oid = str(enriched.get("original_finding_id") or "")
        if nid:
            review_by_id[nid] = enriched
        if oid:
            review_by_id[oid] = enriched
    # Independently corroborated items from Task 8.6 matrix (not model-authored)
    for mx in matrix.get("rows") or []:
        if not mx.get("independent_corroboration"):
            continue
        nid = str(mx.get("normalized_finding_id") or "")
        base = review_by_id.get(nid) or {
            "normalized_finding_id": mx.get("normalized_finding_id"),
            "original_finding_id": mx.get("original_finding_id"),
            "scanner": mx.get("scanner"),
            "state": "CORROBORATED",
            "human_reviewed": False,
            "confirmed": False,
            "note": "Independently corroborated evidence (Task 8.6); not CONFIRMED",
        }
        by_state["CORROBORATED"].append(
            _enrich_finding_provenance(
                {**base, "independent_corroboration": True},
                obs_index=obs_index,
                matrix_index=matrix_index,
                display_state="CORROBORATED",
            )
        )
    # Scanner alerts = original candidates (scanner-reported evidence, not confirmation)
    scanner_items = [
        _enrich_finding_provenance(
            c,
            obs_index=obs_index,
            matrix_index=matrix_index,
            display_state="SCANNER_REPORTED",
        )
        for c in (pilot.get("candidates") or [])
    ]
    by_state["SCANNER_ALERT"] = scanner_items
    by_state["SCANNER_REPORTED"] = scanner_items  # additive alias for UI vocabulary
    # Enforce human-only CONFIRMED: never promote from scanners/model
    by_state["CONFIRMED"] = [
        r for r in by_state["CONFIRMED"] if r.get("human_reviewed") and r.get("confirmed")
    ]
    deleted = load_deleted_finding_ids()
    if deleted:
        by_state = {k: _filter_deleted(v, deleted) for k, v in by_state.items()}
    pack = phase8_reports_pack()
    return {
        "buckets": {k: {"n": len(v), "items": v[:200]} for k, v in by_state.items()},
        "metrics": metrics,
        "matrix_summary": {
            "n_findings": matrix.get("n_findings"),
            "n_independent_corroboration": matrix.get("n_independent_corroboration"),
            "n_confirmed": matrix.get("n_confirmed", 0),
        },
        "confirmed_rule": pack["confirmed_rule"],
        "disclaimer": pack["disclaimer"],
        "phase8_pilot": pack,
        "deleted_overlay": {
            "n_deleted": len(deleted),
            "path": str(DELETED_FINDINGS_PATH.as_posix()),
        },
        "observation_execution_index": {
            oid: {
                "execution_id": art.get("execution_id"),
                "tool_id": art.get("tool_id"),
                "artifact_sha256": art.get("artifact_sha256") or art.get("stdout_sha256"),
            }
            for oid, art in obs_index.items()
        },
    }


def evidence_graph_projection() -> dict[str, Any]:
    """Build a provenance graph from recorded executions + findings — no invented edges."""
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add_node(nid: str, kind: str, label: str, meta: dict | None = None) -> None:
        if nid in seen:
            return
        seen.add(nid)
        nodes.append({"id": nid, "type": kind, "label": label, "meta": meta or {}})

    for art in executions():
        tid = art["tool_id"]
        eid = art["execution_id"]
        oid = art["observation_id"]
        sha = art["artifact_sha256"]
        add_node(f"scanner:{tid}", "Scanner", tid, {"tool_id": tid})
        add_node(f"exec:{eid}", "Execution", eid, art)
        add_node(f"obs:{oid}", "Observation", oid, {"observation_id": oid})
        add_node(f"art:{sha[:16]}", "Artifact", sha[:16] + "…", {"artifact_sha256": sha})
        edges.append({"from": f"scanner:{tid}", "to": f"exec:{eid}", "rel": "executed"})
        edges.append({"from": f"exec:{eid}", "to": f"obs:{oid}", "rel": "produced_observation"})
        edges.append({"from": f"obs:{oid}", "to": f"art:{sha[:16]}", "rel": "stores_artifact"})

    review = _read_json(TASK86 / "candidate_findings_review.json") or {}
    for row in (review.get("findings") or [])[:80]:
        fid = row.get("normalized_finding_id") or row.get("original_finding_id")
        if not fid:
            continue
        add_node(f"finding:{fid}", "CandidateFinding", str(fid)[:40], row)
        oid = row.get("observation_id")
        if oid:
            edges.append({"from": f"obs:{oid}", "to": f"finding:{fid}", "rel": "supports"})
        if row.get("state") == "HUMAN_REVIEW_REQUIRED":
            add_node(f"hr:{fid}", "HumanReview", "review:" + str(fid)[:24], {"state": row.get("state")})
            edges.append({"from": f"finding:{fid}", "to": f"hr:{fid}", "rel": "awaits_review"})

    return {
        "nodes": nodes,
        "edges": edges,
        "note": "Edges derived only from recorded execution/observation/finding links.",
    }


def build_timeline() -> list[dict[str, Any]]:
    """Observable agent/tool events from recorded pilot — no private chain-of-thought."""
    events: list[dict[str, Any]] = []
    exec_log = _read_jsonl(PILOT / "real_execution_log.jsonl")
    replan = _read_jsonl(PILOT / "replanning_trace.jsonl")
    sel = _extract_json_block(PILOT / "tool_selection_report.md")

    events.append(
        {
            "event_id": "evt_request",
            "category": "REQUEST",
            "timestamp": None,
            "summary": "Phase 8 real autonomous pilot assessment request (recorded)",
            "tool_name": None,
            "execution_id": None,
            "observation_id": None,
        }
    )

    decisions = []
    if isinstance(sel, dict):
        decisions = sel.get("decisions") or []
    elif isinstance(sel, list):
        decisions = sel

    for i, d in enumerate(decisions):
        tool = d.get("model_proposed_tool")
        schema_ok = d.get("schema_ok")
        auth = d.get("authorization") or {}
        exe = d.get("execution") or {}
        ts_base = f"decision-{i}"
        events.append(
            {
                "event_id": f"evt_plan_{i}",
                "category": "PLAN",
                "timestamp": None,
                "summary": f"Model decision attempt phase={d.get('phase')} iteration={d.get('iteration')}",
                "tool_name": tool,
                "execution_id": None,
                "observation_id": None,
            }
        )
        if tool:
            events.append(
                {
                    "event_id": f"evt_proposal_{i}",
                    "category": "TOOL_PROPOSAL",
                    "timestamp": None,
                    "summary": f"Proposed tool {tool}",
                    "tool_name": tool,
                    "execution_id": None,
                    "observation_id": None,
                }
            )
        events.append(
            {
                "event_id": f"evt_val_{i}",
                "category": "VALIDATION",
                "timestamp": None,
                "summary": (
                    "Schema valid"
                    if schema_ok
                    else "Schema invalid: " + ", ".join((d.get("validation_reasons") or [])[:4])
                ),
                "tool_name": tool,
                "execution_id": None,
                "observation_id": None,
                "ok": schema_ok,
            }
        )
        if auth:
            events.append(
                {
                    "event_id": f"evt_auth_{i}",
                    "category": "AUTHORIZATION",
                    "timestamp": None,
                    "summary": (
                        "Authorization allowed"
                        if auth.get("allowed")
                        else "Authorization denied: " + ", ".join(auth.get("reasons") or [])
                    ),
                    "tool_name": tool or auth.get("tool_id"),
                    "execution_id": None,
                    "observation_id": None,
                    "ok": auth.get("allowed"),
                    "authorization_id": auth.get("authorization_id"),
                }
            )
        if isinstance(exe, dict) and exe.get("status") == "OK":
            events.append(
                {
                    "event_id": f"evt_exec_{i}",
                    "category": "EXECUTION",
                    "timestamp": None,
                    "summary": f"Real tool execution OK ({tool})",
                    "tool_name": tool,
                    "execution_id": exe.get("execution_id"),
                    "observation_id": exe.get("observation_id"),
                }
            )
            events.append(
                {
                    "event_id": f"evt_obs_{i}",
                    "category": "OBSERVATION",
                    "timestamp": None,
                    "summary": "Observation captured",
                    "tool_name": tool,
                    "execution_id": exe.get("execution_id"),
                    "observation_id": exe.get("observation_id"),
                }
            )
        elif isinstance(exe, dict) and exe.get("status") == "SKIPPED_DUPLICATE":
            events.append(
                {
                    "event_id": f"evt_block_{i}",
                    "category": "BLOCKED",
                    "timestamp": None,
                    "summary": "Duplicate tool invocation skipped",
                    "tool_name": tool,
                    "execution_id": None,
                    "observation_id": None,
                }
            )
        elif d.get("policy") == "no_executable_proposal":
            events.append(
                {
                    "event_id": f"evt_err_{i}",
                    "category": "ERROR",
                    "timestamp": None,
                    "summary": "No executable proposal after schema failure",
                    "tool_name": tool,
                    "execution_id": None,
                    "observation_id": None,
                }
            )

    for row in exec_log:
        res = row.get("result") or {}
        src = row.get("source")
        events.append(
            {
                "event_id": f"evt_log_{res.get('execution_id')}",
                "category": "EXECUTION",
                "timestamp": res.get("started_at"),
                "summary": (
                    f"Executed {row.get('actual_executed_tool')} "
                    + ("(deterministic fallback)" if src else "(LLM-selected)")
                ),
                "tool_name": row.get("actual_executed_tool"),
                "execution_id": res.get("execution_id"),
                "observation_id": res.get("observation_id"),
                "selection_source": src or "llm_p2",
            }
        )

    for i, row in enumerate(replan):
        if "stop" in row:
            events.append(
                {
                    "event_id": f"evt_replan_stop_{i}",
                    "category": "REPLANNING",
                    "timestamp": None,
                    "summary": f"Stop: {row.get('stop')} tool={row.get('tool')}",
                    "tool_name": row.get("tool") or row.get("proposed"),
                    "execution_id": None,
                    "observation_id": None,
                }
            )
        elif row.get("phase") == "nuclei_followup" or "nuclei_followup" in row:
            events.append(
                {
                    "event_id": f"evt_replan_nuc_{i}",
                    "category": "REPLANNING",
                    "timestamp": None,
                    "summary": row.get("rationale")
                    or "Deterministic nuclei follow-up after model schema failure",
                    "tool_name": row.get("tool") or "nuclei_scan",
                    "execution_id": row.get("executed"),
                    "observation_id": None,
                }
            )

    events.append(
        {
            "event_id": "evt_completed",
            "category": "COMPLETED",
            "timestamp": None,
            "summary": "Recorded pilot complete; reports available under phase8/real_autonomous_pilot",
            "tool_name": None,
            "execution_id": None,
            "observation_id": None,
        }
    )
    return events


def replay_events() -> Iterator[dict[str, Any]]:
    """SSE-friendly ordered animation cues derived from recorded timeline."""
    for i, ev in enumerate(build_timeline()):
        brain = "IDLE"
        cat = ev["category"]
        if cat in ("PLAN", "ANALYSIS"):
            brain = "THINKING"
        elif cat == "TOOL_PROPOSAL":
            brain = "TOOL_SELECTION"
        elif cat == "COMMAND":
            brain = "SENDING_COMMAND"
        elif cat == "EXECUTION":
            brain = "SENDING_COMMAND"
        elif cat == "OBSERVATION":
            brain = "RECEIVING_RESULT"
        elif cat in ("FINDING",):
            brain = "ANALYZING"
        elif cat in ("ERROR", "BLOCKED"):
            brain = "ERROR"
        elif cat == "COMPLETED":
            brain = "IDLE"
        yield {
            "seq": i,
            "type": "AgentEvent",
            "brain_state": brain,
            "event": ev,
            "progress_percent": None,
            "source": "RECORDED_PILOT_REPLAY",
            "mock_fixture": False,
        }


def prepare_assessment() -> dict[str, Any]:
    """Pre-flight only — never starts scanners."""
    return {
        "ok": False,
        "can_start": False,
        "reason": "new_assessment_requires_separate_explicit_approval",
        "model": model_status(),
        "tools": tools_status(),
        "authorization": load_authorization(),
        "assessment": assessment_snapshot(),
        "message": (
            "Command Center will not start scanners. "
            "Use recorded Phase 8 pilot replay for visualization."
        ),
    }


def status_payload(health_model: dict[str, Any] | None = None) -> dict[str, Any]:
    from research.phase8_command_center_v1.live_session import (
        STORE,
        live_infer_gate_open,
        live_scan_gate_open,
    )

    live_sessions = STORE.list_sessions()
    active_live = next(
        (
            s
            for s in reversed(live_sessions)
            if s.get("live_session_authorized") and s.get("status") in {"AUTHORIZED", "RUNNING"}
        ),
        None,
    )
    return {
        "ok": True,
        "backend": "websec_research_console",
        "command_center_api": "phase8_command_center_v1",
        "utc": datetime.now(timezone.utc).isoformat(),
        "model": {**model_status(), "health": health_model},
        "authorization": load_authorization(),
        "live_authorization": {
            "live_session_authorized": bool(active_live),
            "active_session_id": (active_live or {}).get("session_id"),
            "live_scan_gate_open": live_scan_gate_open(),
            "live_infer_gate_open": live_infer_gate_open(),
            "note": "Historical pilot auth is not live. Bind a new AgentAuthorization per session.",
        },
        "assessment": assessment_snapshot(),
        "tools": tools_status(),
        "pilot_dir_exists": PILOT.exists(),
        "task86_dir_exists": TASK86.exists(),
        "sse": {
            "recorded_replay": "/api/research/command-center/events/stream",
            "live_session": "/api/research/command-center/live/sessions/{id}/events/stream",
            "mode": "dual_recorded_and_live",
            "live_scan_stream": True,
            "live_scan_gate_open": live_scan_gate_open(),
        },
        "missing_backend": [
            "Live FROZEN GPU inference still gated off by default (WEBSEC_CC_ALLOW_LIVE_INFER)",
            "Live scanner feature may be enabled; execution still requires fresh authorization_v1 per session",
        ],
    }


_SECRET_RE = re.compile(
    r"(?i)(api[_-]?key|password|secret|token|authorization|bearer)\s*[:=]\s*\S+"
)


def _redact_untrusted(value: Any) -> Any:
    """Redact credential-like substrings; treat model/scanner text as untrusted."""
    if value is None:
        return None
    if isinstance(value, str):
        return _SECRET_RE.sub(r"\1=[REDACTED]", value)
    if isinstance(value, list):
        return [_redact_untrusted(v) for v in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            lk = str(k).lower()
            if any(s in lk for s in ("password", "api_key", "apikey", "secret", "token", "credential")):
                out[k] = "[REDACTED]"
            else:
                out[k] = _redact_untrusted(v)
        return out
    return value


def _nr(value: Any) -> Any:
    if value is None or value == "":
        return "NOT RECORDED"
    return value


def _activity_event(
    *,
    event_id: str,
    category: str,
    timestamp: str | None,
    session_id: str,
    component: str,
    component_class: str,
    summary: str,
    seq: int,
    outcome: str = "INFO",
    parent_event_id: str | None = None,
    tool_name: str | None = None,
    selection_kind: str | None = None,
    details: dict[str, Any] | None = None,
    source_artifact: str,
    integrity_ref: str | None = None,
    record_kind: str = "RECORDED",
    source_record_id: str | None = None,
    links: dict[str, Any] | None = None,
    stamp_now: bool = False,
) -> dict[str, Any]:
    """Build Activity Log V2 event. Historical callers must not set stamp_now."""
    from research.phase8_command_center_v1.activity_telemetry_v2 import make_activity_event

    return make_activity_event(
        event_id=event_id,
        category=category,
        session_id=session_id,
        component=component,
        component_class=component_class,
        summary=summary,
        seq=seq,
        timestamp_utc=timestamp,
        outcome=outcome,
        parent_event_id=parent_event_id,
        tool_name=tool_name,
        selection_kind=selection_kind,
        details=details,
        source_artifact=source_artifact,
        integrity_ref=integrity_ref,
        record_kind=record_kind,  # type: ignore[arg-type]
        source_record_id=source_record_id,
        links=links,
        stamp_now=stamp_now,
        read_only=True,
    )


def activity_log_pack() -> dict[str, Any]:
    """
    Read-only AI Agent Activity Log from sealed Phase 8 pilot records.
    Does not invent raw model completions or unrecorded inference timings.
    """
    eval_m = _read_json(PILOT / "evaluation_metrics.json") or {}
    sel = _extract_json_block(PILOT / "tool_selection_report.md") or {}
    exec_log = _read_jsonl(PILOT / "real_execution_log.jsonl")
    replan = _read_jsonl(PILOT / "replanning_trace.jsonl")
    manifest = load_manifest()
    session_id = "sess_phase8_real_pilot_01"
    assessment_id = eval_m.get("assessment_id") or manifest.get("assessment_id") or "asmt_phase8_real_pilot_01"
    adapter = eval_m.get("adapter_sha256") or ADAPTER_SHA
    prompt = eval_m.get("prompt") or (sel.get("prompt") if isinstance(sel, dict) else None) or "P2"
    model_identity = "FROZEN Qwen3.5-9B Base + LoRA"
    events: list[dict[str, Any]] = []
    seq = 0

    def nxt() -> int:
        nonlocal seq
        seq += 1
        return seq

    # Session boundary (derived from sealed assessment/session identifiers — not a live create call)
    events.append(
        _activity_event(
            event_id="act_session_created",
            category="SESSION_CREATED",
            timestamp=None,
            session_id=session_id,
            component="phase8_pilot_record",
            component_class="ORCHESTRATOR",
            summary=f"Recorded Phase 8 pilot session {session_id} / assessment {assessment_id}",
            seq=nxt(),
            outcome="INFO",
            source_artifact=str(PILOT / "evaluation_metrics.json"),
            integrity_ref=None,
            record_kind="DERIVED_SUMMARY",
            details={
                "model_identity": model_identity,
                "model_adapter_hash": adapter,
                "prompt_case_ref": prompt,
                "note": "Derived from sealed pilot assessment identifiers; discrete create telemetry NOT RECORDED.",
            },
        )
    )

    decisions = []
    if isinstance(sel, dict):
        decisions = list(sel.get("decisions") or [])
    for i, d in enumerate(decisions):
        parent = f"act_decision_{i}"
        tool = d.get("model_proposed_tool")
        schema_ok = d.get("schema_ok")
        reasons = d.get("validation_reasons") or []
        auth = d.get("authorization")
        exe = d.get("execution") if isinstance(d.get("execution"), dict) else None
        phase = d.get("phase")
        iteration = d.get("iteration")
        base_details = {
            "model_identity": model_identity,
            "model_adapter_hash": adapter,
            "prompt_case_ref": prompt,
            "raw_model_output": "NOT RECORDED",
            "parsed_tool_proposal": _redact_untrusted(
                {
                    "phase": phase,
                    "iteration": iteration,
                    "decision_kind": d.get("decision_kind"),
                    "model_proposed_tool": tool,
                    "selection_source": d.get("selection_source") or "llm_p2",
                }
            ),
            "schema_validation_result": "VALID" if schema_ok else "INVALID",
            "validation_errors": reasons if reasons else ([] if schema_ok else "NOT RECORDED"),
            "note": "Parsed decision fields from tool_selection_report.md; raw completion text not retained.",
        }
        proposal_id = f"proposal_pilot_{i}"
        auth_id = None
        if isinstance(auth, dict):
            auth_id = auth.get("authorization_id") or auth.get("auth_id")
        # Proposal / validation
        if tool is not None or schema_ok is False:
            events.append(
                _activity_event(
                    event_id=f"act_proposal_{i}",
                    category="TOOL_PROPOSAL_GENERATED",
                    timestamp=None,
                    session_id=session_id,
                    component="frozen_model_p2",
                    component_class="MODEL",
                    summary=(
                        f"Model proposed {tool}"
                        if tool
                        else f"Model decision attempt failed to yield a tool (phase={phase} iter={iteration})"
                    ),
                    seq=nxt(),
                    outcome="INFO" if tool else "FAILURE",
                    tool_name=tool,
                    selection_kind="model",
                    source_artifact=str(PILOT / "tool_selection_report.md"),
                    source_record_id=f"tool_selection_report.decisions[{i}]",
                    links={"proposal_id": proposal_id},
                    details=base_details,
                )
            )
            events.append(
                _activity_event(
                    event_id=f"act_validate_{i}",
                    category="TOOL_PROPOSAL_VALIDATED" if schema_ok else "TOOL_PROPOSAL_REJECTED",
                    timestamp=None,
                    session_id=session_id,
                    component="decision_schema_validator",
                    component_class="ORCHESTRATOR",
                    summary=(
                        f"Schema validation OK for {tool}"
                        if schema_ok
                        else "Schema validation FAILED: " + ", ".join(str(r) for r in reasons[:6])
                    ),
                    seq=nxt(),
                    outcome="SUCCESS" if schema_ok else "REJECTED",
                    parent_event_id=f"act_proposal_{i}",
                    tool_name=tool,
                    selection_kind="model",
                    source_artifact=str(PILOT / "tool_selection_report.md"),
                    source_record_id=f"tool_selection_report.decisions[{i}].validation",
                    links={"proposal_id": proposal_id},
                    details=base_details,
                )
            )
        if isinstance(auth, dict):
            allowed = bool(auth.get("allowed"))
            events.append(
                _activity_event(
                    event_id=f"act_auth_{i}",
                    category="AUTHORIZATION_CHECKED",
                    timestamp=None,
                    session_id=str(auth.get("session_id") or session_id),
                    component="authorization_v1",
                    component_class="AUTHORIZATION",
                    summary=(
                        f"Authorization allowed for {auth.get('tool_id') or tool}"
                        if allowed
                        else "Authorization denied: " + ", ".join(auth.get("reasons") or [])
                    ),
                    seq=nxt(),
                    outcome="SUCCESS" if allowed else "REJECTED",
                    parent_event_id=f"act_validate_{i}",
                    tool_name=auth.get("tool_id") or tool,
                    selection_kind="model",
                    source_artifact=str(PILOT / "tool_selection_report.md"),
                    source_record_id=str(auth_id or f"tool_selection_report.decisions[{i}].authorization"),
                    links={
                        "proposal_id": proposal_id,
                        "authorization_id": auth_id,
                        "execution_id": (exe or {}).get("execution_id") if exe else None,
                    },
                    details={
                        **base_details,
                        "authorization_decision": _redact_untrusted(auth),
                        "selected_tool": auth.get("tool_id") or tool,
                    },
                )
            )
        if schema_ok and isinstance(auth, dict) and auth.get("allowed") and tool:
            events.append(
                _activity_event(
                    event_id=f"act_selected_{i}",
                    category="TOOL_SELECTED",
                    timestamp=None,
                    session_id=session_id,
                    component="ooda_orchestrator",
                    component_class="ORCHESTRATOR",
                    summary=f"Tool selected for execution path: {tool}",
                    seq=nxt(),
                    outcome="SUCCESS",
                    parent_event_id=f"act_auth_{i}",
                    tool_name=tool,
                    selection_kind="model",
                    source_artifact=str(PILOT / "tool_selection_report.md"),
                    source_record_id=f"tool_selection_report.decisions[{i}].selection",
                    links={
                        "proposal_id": proposal_id,
                        "authorization_id": auth_id,
                        "execution_id": (exe or {}).get("execution_id") if exe else None,
                        "observation_id": (exe or {}).get("observation_id") if exe else None,
                        "artifact_sha256": (exe or {}).get("artifact_sha256") if exe else None,
                    },
                    details={
                        **base_details,
                        "authorization_decision": _redact_untrusted(auth),
                        "selected_tool": tool,
                        "execution_id": (exe or {}).get("execution_id") or "NOT RECORDED",
                        "observation_id": (exe or {}).get("observation_id") or "NOT RECORDED",
                        "artifact_sha256": (exe or {}).get("artifact_sha256") or "NOT RECORDED",
                    },
                )
            )

    # Real scanner executions (append-only sealed log)
    for row in exec_log:
        res = row.get("result") or {}
        tool = row.get("actual_executed_tool")
        src = row.get("source")
        is_fallback = bool(src) and "deterministic" in str(src)
        eid = res.get("execution_id")
        oid = res.get("observation_id")
        sha = res.get("artifact_sha256") or res.get("stdout_sha256")
        started = res.get("started_at")
        completed = res.get("completed_at")
        ok = bool(res.get("ok")) and res.get("exit_code") == 0
        parent = f"act_exec_start_{eid}"
        exec_links = {
            "execution_id": eid,
            "observation_id": oid,
            "artifact_sha256": sha,
            "evidence_graph_ref": f"evidence_graph:observation:{oid}" if oid else None,
        }
        if is_fallback:
            events.append(
                _activity_event(
                    event_id=f"act_fallback_{eid}",
                    category="FALLBACK_TRIGGERED",
                    timestamp=started,
                    session_id=session_id,
                    component="deterministic_fallback",
                    component_class="FALLBACK",
                    summary=f"Deterministic fallback launched {tool} (NOT model-selected)",
                    seq=nxt(),
                    outcome="INFO",
                    tool_name=tool,
                    selection_kind="deterministic",
                    source_artifact=str(PILOT / "real_execution_log.jsonl"),
                    source_record_id=str(eid or "NOT RECORDED"),
                    integrity_ref=sha,
                    links=exec_links,
                    details={
                        "model_identity": model_identity,
                        "model_adapter_hash": adapter,
                        "prompt_case_ref": prompt,
                        "raw_model_output": "NOT RECORDED",
                        "parsed_tool_proposal": "NOT RECORDED — deterministic path",
                        "selected_tool": tool,
                        "execution_id": eid,
                        "observation_id": oid,
                        "artifact_sha256": sha,
                        "artifact_ref": res.get("artifact_ref"),
                        "note": str(src),
                    },
                )
            )
        events.append(
            _activity_event(
                event_id=parent,
                category="TOOL_EXECUTION_STARTED",
                timestamp=started,
                session_id=session_id,
                component=str(tool or "scanner"),
                component_class="SCANNER",
                summary=f"Scanner execution started: {tool}",
                seq=nxt(),
                outcome="INFO",
                parent_event_id=f"act_fallback_{eid}" if is_fallback else None,
                tool_name=tool,
                selection_kind="deterministic" if is_fallback else "model",
                source_artifact=str(PILOT / "real_execution_log.jsonl"),
                source_record_id=str(eid or "NOT RECORDED"),
                integrity_ref=sha,
                links=exec_links,
                details={
                    "selected_tool": tool,
                    "execution_id": eid,
                    "observation_id": oid,
                    "artifact_sha256": sha,
                    "artifact_ref": res.get("artifact_ref"),
                    "argv_recorded": _redact_untrusted(res.get("argv")),
                    "note": "argv is audit-only display; page cannot execute commands.",
                },
            )
        )
        events.append(
            _activity_event(
                event_id=f"act_exec_done_{eid}",
                category="TOOL_EXECUTION_COMPLETED" if ok else "TOOL_EXECUTION_FAILED",
                timestamp=completed or row.get("timestamp"),
                session_id=session_id,
                component=str(tool or "scanner"),
                component_class="SCANNER",
                summary=(
                    f"Scanner execution completed: {tool} exit={res.get('exit_code')}"
                    if ok
                    else f"Scanner execution failed: {tool} exit={res.get('exit_code')}"
                ),
                seq=nxt(),
                outcome="SUCCESS" if ok else "FAILURE",
                parent_event_id=parent,
                tool_name=tool,
                selection_kind="deterministic" if is_fallback else "model",
                source_artifact=str(PILOT / "real_execution_log.jsonl"),
                source_record_id=str(eid or "NOT RECORDED"),
                integrity_ref=sha,
                links=exec_links,
                details={
                    "selected_tool": tool,
                    "execution_id": eid,
                    "observation_id": oid,
                    "artifact_sha256": sha,
                    "artifact_ref": res.get("artifact_ref"),
                    "argv_recorded": _redact_untrusted(res.get("argv")),
                    "note": f"duration_ms={res.get('duration_ms')} is_mock={res.get('is_mock')}",
                },
            )
        )
        if oid:
            events.append(
                _activity_event(
                    event_id=f"act_obs_{oid}",
                    category="OBSERVATION_CAPTURED",
                    timestamp=completed or row.get("timestamp"),
                    session_id=session_id,
                    component="observation_layer",
                    component_class="EVIDENCE",
                    summary=f"Observation captured {oid}",
                    seq=nxt(),
                    outcome="SUCCESS",
                    parent_event_id=f"act_exec_done_{eid}",
                    tool_name=tool,
                    selection_kind="deterministic" if is_fallback else "model",
                    source_artifact=str(PILOT / "real_execution_log.jsonl"),
                    source_record_id=str(oid),
                    integrity_ref=sha,
                    links=exec_links,
                    details={
                        "execution_id": eid,
                        "observation_id": oid,
                        "artifact_sha256": sha,
                        "artifact_ref": res.get("artifact_ref"),
                        "evidence_graph_ref": f"evidence_graph:observation:{oid}",
                    },
                )
            )
            events.append(
                _activity_event(
                    event_id=f"act_eg_{oid}",
                    category="EVIDENCE_GRAPH_UPDATED",
                    timestamp=completed or row.get("timestamp"),
                    session_id=session_id,
                    component="evidence_graph",
                    component_class="EVIDENCE",
                    summary=f"Evidence graph linked observation {oid}",
                    seq=nxt(),
                    outcome="INFO",
                    parent_event_id=f"act_obs_{oid}",
                    tool_name=tool,
                    source_artifact=str(PILOT / "evidence_graph_report.md"),
                    source_record_id=str(oid),
                    integrity_ref=sha,
                    record_kind="DERIVED_SUMMARY",
                    links=exec_links,
                    details={
                        "execution_id": eid,
                        "observation_id": oid,
                        "artifact_sha256": sha,
                        "evidence_graph_ref": f"evidence_graph:observation:{oid}",
                        "note": "Derived from recorded observation↔artifact links; not a separate write log.",
                    },
                )
            )

    # Replanning / stop conditions
    for i, row in enumerate(replan):
        if "stop" in row:
            events.append(
                _activity_event(
                    event_id=f"act_replan_stop_{i}",
                    category="AGENT_REPLAN",
                    timestamp=None,
                    session_id=session_id,
                    component="ooda_orchestrator",
                    component_class="ORCHESTRATOR",
                    summary=f"Replan stop: {row.get('stop')} tool={row.get('tool')}",
                    seq=nxt(),
                    outcome="PARTIAL",
                    tool_name=row.get("tool") or row.get("proposed"),
                    selection_kind="model",
                    source_artifact=str(PILOT / "replanning_trace.jsonl"),
                    details={
                        "parsed_tool_proposal": _redact_untrusted(row),
                        "selected_tool": row.get("tool") or row.get("proposed"),
                        "note": "Recorded replan/stop row; not model chain-of-thought.",
                    },
                )
            )
        elif row.get("phase") == "nuclei_followup" or "nuclei_followup" in row:
            events.append(
                _activity_event(
                    event_id=f"act_replan_fallback_{i}",
                    category="FALLBACK_TRIGGERED",
                    timestamp=None,
                    session_id=session_id,
                    component="deterministic_fallback",
                    component_class="FALLBACK",
                    summary=row.get("rationale")
                    or "Deterministic nuclei follow-up after model schema failure",
                    seq=nxt(),
                    outcome="INFO",
                    tool_name=row.get("tool") or "nuclei_scan",
                    selection_kind="deterministic",
                    source_artifact=str(PILOT / "replanning_trace.jsonl"),
                    details={
                        "parsed_tool_proposal": "NOT RECORDED — deterministic path",
                        "selected_tool": row.get("tool") or "nuclei_scan",
                        "execution_id": row.get("executed"),
                        "note": row.get("source") or row.get("rationale"),
                    },
                )
            )

    events.append(
        _activity_event(
            event_id="act_session_completed",
            category="SESSION_COMPLETED",
            timestamp=eval_m.get("generated_at"),
            session_id=session_id,
            component="phase8_pilot_record",
            component_class="ORCHESTRATOR",
            summary="Recorded Phase 8 pilot assessment complete",
            seq=nxt(),
            outcome="SUCCESS",
            source_artifact=str(PILOT / "evaluation_metrics.json"),
            record_kind="DERIVED_SUMMARY",
            details={
                "model_identity": model_identity,
                "model_adapter_hash": adapter,
                "prompt_case_ref": prompt,
                "note": "Completion marker from evaluation_metrics.generated_at.",
            },
        )
    )

    # Causal append order (seq) preserves proposal→auth→exec relationships.
    # UTC timestamps are displayed when recorded; missing times are NOT RECORDED.
    events.sort(key=lambda ev: int(ev.get("seq") or 0))

    # Historical pilot model decision summary — fixed sealed metrics; not live-session
    ts_m = eval_m.get("tool_selection") or {}
    model_vs = ts_m.get("model_vs_executed") or []
    tool_attr = []
    for row in model_vs:
        tool = row.get("actual_executed_tool")
        llm = bool(row.get("llm_selected"))
        if tool == "nmap_scan":
            tool_attr.append({"tool": "Nmap", "attribution": "model-selected", "llm_selected": True})
        elif tool == "zap_passive_or_active":
            tool_attr.append({"tool": "ZAP", "attribution": "model-selected", "llm_selected": True})
        elif tool == "nuclei_scan":
            tool_attr.append(
                {
                    "tool": "Nuclei",
                    "attribution": "deterministic fallback, NOT model-selected",
                    "llm_selected": False,
                }
            )
        else:
            tool_attr.append(
                {
                    "tool": tool or "NOT RECORDED",
                    "attribution": "NOT RECORDED",
                    "llm_selected": llm,
                }
            )

    historical_model_decision = {
        "label": "HISTORICAL_PHASE8_PILOT",
        "note": (
            "Fixed Phase 8 pilot measurements from sealed evaluation_metrics.json. "
            "Do not mix with future live-session telemetry."
        ),
        "model": model_identity,
        "candidate": prompt,
        "adapter_sha256": adapter,
        "tool_selection_outcome": "PARTIAL",
        "schema_valid_decisions": f"{ts_m.get('n_schema_ok')}/{ts_m.get('n_model_decisions')}"
        if ts_m.get("n_schema_ok") is not None
        else "NOT RECORDED",
        "schema_failures": f"{ts_m.get('n_schema_fail')}/{ts_m.get('n_model_decisions')}"
        if ts_m.get("n_schema_fail") is not None
        else "NOT RECORDED",
        "tools": tool_attr,
        "model_confirmed_vulnerabilities": 0,
        "live_inference_on_reports": False,
        "source": str(PILOT / "evaluation_metrics.json"),
    }

    historical_events = list(events)
    historical_n = len(historical_events)

    # Append live-session projections (never mutate sealed pilot projection).
    from research.phase8_command_center_v1.activity_telemetry_v2 import (
        SCHEMA_VERSION as ACTIVITY_SCHEMA_V2,
        coverage_summary,
        project_live_event,
    )
    from research.phase8_command_center_v1.live_session import STORE as LIVE_STORE

    live_events: list[dict[str, Any]] = []
    live_sessions_meta: list[dict[str, Any]] = []
    seq_base = historical_n
    for live_status in LIVE_STORE.list_sessions():
        sid = str(live_status.get("session_id") or "")
        sess = LIVE_STORE.get(sid)
        if sess is None:
            continue
        projected: list[dict[str, Any]] = []
        prev_id: str | None = None
        for lev in sess.events:
            pev = project_live_event(lev, seq_offset=seq_base, parent_event_id=None)
            # Prefer payload parent; else chain consecutive live events within session
            if not pev.get("parent_event_id") and prev_id:
                # Do not invent causal links across unrelated types — only keep payload parents.
                pass
            projected.append(pev)
            prev_id = pev["event_id"]
        if projected:
            # Re-number live seq continuously after historical for pack-wide ordering
            for i, pev in enumerate(projected, start=1):
                pev["seq"] = seq_base + i
                pev["sort_key"] = pev.get("timestamp_utc") or f"~seq-{pev['seq']:05d}"
                # Recompute integrity after seq rewrite
                from research.phase8_command_center_v1.activity_telemetry_v2 import (
                    compute_integrity_hash,
                )

                pev.pop("integrity_hash", None)
                pev["integrity_hash"] = compute_integrity_hash(pev)
            seq_base += len(projected)
            live_events.extend(projected)
            live_sessions_meta.append(
                {
                    "session_id": sid,
                    "assessment_id": live_status.get("assessment_id"),
                    "kind": "LIVE_SESSION",
                    "target": live_status.get("target_url"),
                    "status": live_status.get("status"),
                    "n_events": len(projected),
                    "immutable_historical": False,
                }
            )

    # Phase 8.9B recommendation activity (in-memory; never mutates sealed pilot)
    from research.finding_recommendation_v1.store import STORE as REC_STORE

    rec_events_raw = REC_STORE.activity_events()
    rec_events: list[dict[str, Any]] = []
    if rec_events_raw:
        for i, pev in enumerate(rec_events_raw, start=1):
            ev = dict(pev)
            ev["seq"] = seq_base + i
            ev["sort_key"] = ev.get("timestamp_utc") or f"~seq-{ev['seq']:05d}"
            from research.phase8_command_center_v1.activity_telemetry_v2 import (
                compute_integrity_hash,
            )

            ev.pop("integrity_hash", None)
            ev["integrity_hash"] = compute_integrity_hash(ev)
            rec_events.append(ev)
        seq_base += len(rec_events)

    all_events = historical_events + live_events + rec_events
    # Pack order: historical seq then live seq (already assigned)
    all_events.sort(key=lambda ev: int(ev.get("seq") or 0))

    sessions = [
        {
            "session_id": session_id,
            "assessment_id": assessment_id,
            "kind": "RECORDED_PHASE8_PILOT",
            "target": eval_m.get("target") or manifest.get("target"),
            "n_events": historical_n,
            "immutable": True,
        },
        *live_sessions_meta,
    ]
    if rec_events:
        sessions.append(
            {
                "session_id": "sess_finding_recommendation_89b",
                "assessment_id": "asmt_finding_recommendation_89b",
                "kind": "FINDING_RECOMMENDATION",
                "target": "http://127.0.0.1:3000",
                "n_events": len(rec_events),
                "immutable": False,
            }
        )

    hist_cov = coverage_summary(historical_events)
    live_cov = coverage_summary(live_events)
    all_cov = coverage_summary(all_events)

    missing_telemetry = [
        "HISTORICAL: MODEL_INFERENCE_STARTED / MODEL_INFERENCE_COMPLETED timings were not retained per call.",
        "HISTORICAL: Raw model completion text was not retained (parsed decision fields only).",
        "HISTORICAL: AGENT_INITIALIZED discrete event was not recorded.",
        "HISTORICAL: Some decision/replan rows lack UTC timestamps (ordered by sealed record sequence).",
        "HISTORICAL: model_inference_id was not assigned in the sealed pilot (NOT RECORDED).",
        "V2 NEW/LIVE: UTC timestamps, integrity_hash, links, and raw I/O digests are recorded when available.",
        "Live inference remains disabled by default; Activity Log never triggers scan or GPU inference.",
    ]

    categories_present = sorted({e["category"] for e in all_events})
    return {
        "schema_version": ACTIVITY_SCHEMA_V2,
        "read_only": True,
        "triggers_scan": False,
        "triggers_inference": False,
        "live_infer_default": False,
        "historical_immutable": True,
        "sessions": sessions,
        "default_session_id": session_id,
        "events": all_events,
        "historical_event_ids": [e["event_id"] for e in historical_events],
        "historical_model_decision": historical_model_decision,
        "missing_telemetry": missing_telemetry,
        "telemetry_coverage": {
            "schema_version": ACTIVITY_SCHEMA_V2,
            "historical": hist_cov,
            "live": live_cov,
            "combined": all_cov,
            "before_after": {
                "before": {
                    "schema_version": "activity_log_v1",
                    "integrity_hash": False,
                    "links_block": False,
                    "raw_io_sha256": False,
                    "live_session_merge": False,
                    "seq_vs_timestamp_separated": "partial",
                },
                "after": {
                    "schema_version": ACTIVITY_SCHEMA_V2,
                    "integrity_hash": True,
                    "links_block": True,
                    "raw_io_sha256": True,
                    "live_session_merge": True,
                    "seq_vs_timestamp_separated": True,
                    "historical_null_timestamps_preserved": True,
                    "historical_raw_output_not_fabricated": True,
                },
            },
        },
        "categories_present": categories_present,
        "category_vocabulary": [
            "SESSION_CREATED",
            "AGENT_INITIALIZED",
            "MODEL_INFERENCE_STARTED",
            "MODEL_INFERENCE_COMPLETED",
            "FINDING_ANALYZED",
            "TOOL_PROPOSAL_GENERATED",
            "TOOL_PROPOSAL_VALIDATED",
            "TOOL_PROPOSAL_REJECTED",
            "AUTHORIZATION_CHECKED",
            "TOOL_SELECTED",
            "TOOL_EXECUTION_STARTED",
            "TOOL_EXECUTION_COMPLETED",
            "TOOL_EXECUTION_FAILED",
            "FALLBACK_TRIGGERED",
            "OBSERVATION_CAPTURED",
            "EVIDENCE_GRAPH_UPDATED",
            "AGENT_REPLAN",
            "SESSION_COMPLETED",
        ],
        "provenance_note": (
            "Historical events are projected append-only from sealed pilot JSON/JSONL (immutable). "
            "Live-session events are appended as Activity Log V2 projections with UTC timestamps. "
            "Finding-recommendation events (Phase 8.9B) are in-memory only and never imply tool execution. "
            "Missing historical fields display as NOT RECORDED and are never fabricated."
        ),
        "recommendation_activity_n": len(rec_events),
    }


WORKSPACE_ROOTS = {
    "pilot": PILOT,
    "task86": TASK86,
    "runtime": CC_RUNTIME,
}
WORKSPACE_TEXT_SUFFIXES = {".md", ".json", ".jsonl", ".yaml", ".yml", ".txt", ".csv", ".log"}


def workspace_pack(limit: int = 500) -> dict[str, Any]:
    """Read-only listing of lab report and evidence files."""
    entries: list[dict[str, Any]] = []
    for key, root in WORKSPACE_ROOTS.items():
        if not root.exists():
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            rel = f"{key}/{path.relative_to(root).as_posix()}"
            suffix = path.suffix.lower()
            entries.append(
                {
                    "path": rel,
                    "name": path.name,
                    "folder": "/".join(rel.split("/")[:-1]),
                    "size": path.stat().st_size,
                    "kind": "text" if suffix in WORKSPACE_TEXT_SUFFIXES else "binary",
                    "mtime": datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(),
                }
            )
            if len(entries) >= limit:
                break
        if len(entries) >= limit:
            break
    return {
        "read_only": True,
        "writable": False,
        "roots": list(WORKSPACE_ROOTS),
        "n_entries": len(entries),
        "entries": entries,
        "note": "Read-only lab report and evidence files. Upload, edit, and delete are disabled.",
    }


def workspace_target(rel: str) -> Path:
    cleaned = (rel or "").replace("\\", "/").lstrip("/")
    parts = [p for p in cleaned.split("/") if p]
    if not parts or any(p in {".", ".."} for p in parts):
        raise ValueError("invalid_path")
    root_key, rest = parts[0], parts[1:]
    root = WORKSPACE_ROOTS.get(root_key)
    if root is None or not rest:
        raise ValueError("path_not_allowed")
    target = (root.joinpath(*rest)).resolve()
    try:
        target.relative_to(root.resolve())
    except ValueError as exc:
        raise ValueError("path_not_allowed") from exc
    if not target.is_file():
        raise FileNotFoundError(cleaned)
    return target


def workspace_list(rel: str = "") -> dict[str, Any]:
    """Read-only directory listing for the lab workspace. Does not upload, edit, or delete."""
    cleaned = (rel or "").replace("\\", "/").strip("/")
    if not cleaned:
        entries = []
        for key, root in WORKSPACE_ROOTS.items():
            entries.append(
                {
                    "path": key,
                    "name": key,
                    "kind": "dir",
                    "size": 0,
                    "exists": root.exists(),
                }
            )
        return {
            "path": "",
            "read_only": True,
            "writable": False,
            "n_entries": len(entries),
            "entries": entries,
            "note": "Workspace roots only. Upload, edit, and delete are disabled.",
        }
    parts = [p for p in cleaned.split("/") if p]
    if any(p in {".", ".."} for p in parts):
        raise ValueError("invalid_path")
    root_key, rest = parts[0], parts[1:]
    root = WORKSPACE_ROOTS.get(root_key)
    if root is None:
        raise ValueError("path_not_allowed")
    target = root.joinpath(*rest).resolve() if rest else root.resolve()
    try:
        target.relative_to(root.resolve())
    except ValueError as exc:
        raise ValueError("path_not_allowed") from exc
    if not target.exists() or not target.is_dir():
        raise FileNotFoundError(cleaned)
    entries = []
    for path in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
        child = f"{cleaned}/{path.name}"
        if path.is_dir():
            entries.append({"path": child, "name": path.name, "kind": "dir", "size": 0})
            continue
        suffix = path.suffix.lower()
        entries.append(
            {
                "path": child,
                "name": path.name,
                "kind": "text" if suffix in WORKSPACE_TEXT_SUFFIXES else "binary",
                "size": path.stat().st_size,
            }
        )
    parent = "/".join(parts[:-1])
    return {
        "path": cleaned,
        "parent": parent,
        "read_only": True,
        "writable": False,
        "n_entries": len(entries),
        "entries": entries,
        "note": "Read-only lab directory. Upload, edit, and delete are disabled.",
    }


def workspace_read(rel: str, max_bytes: int = 200_000) -> dict[str, Any]:
    target = workspace_target(rel)
    cleaned = (rel or "").replace("\\", "/").lstrip("/")
    suffix = target.suffix.lower()
    size = target.stat().st_size
    data = target.read_bytes()[:max_bytes]
    truncated = size > max_bytes
    if suffix not in WORKSPACE_TEXT_SUFFIXES:
        return {
            "path": cleaned,
            "binary": True,
            "size": size,
            "preview": None,
            "truncated": truncated,
            "sha256": hashlib.sha256(target.read_bytes()).hexdigest() if size <= 5_000_000 else None,
        }
    return {
        "path": cleaned,
        "binary": False,
        "size": size,
        "preview": data.decode("utf-8", errors="replace"),
        "truncated": truncated,
        "sha256": hashlib.sha256(target.read_bytes()).hexdigest() if size <= 5_000_000 else None,
    }
