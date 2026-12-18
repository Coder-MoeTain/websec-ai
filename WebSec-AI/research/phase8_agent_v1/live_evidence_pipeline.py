"""Phase 9.4 — Real evidence pipeline over Phase 9.3 LIVE pilot artifacts.

Uses persisted executions/CAS only. Does not rerun scanners, open LIVE gates,
or mark findings CONFIRMED.
"""

from __future__ import annotations

import hashlib
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from uuid import uuid4

from research.autonomous_assessment_v1.blinded_gt import FORBIDDEN_BLIND_FIELDS
from research.autonomous_execution_v1.events import utc_now
from research.autonomous_execution_v1.policy import LAB_TARGET
from research.phase8_agent_v1.command_center_bridge import build_event_stream
from research.phase8_agent_v1.cross_domain_graph import build_cross_domain_graph
from research.phase8_agent_v1.finding_verify import verify_findings
from research.phase8_agent_v1.report_generator import generate_security_report
from research.phase8_agent_v1.threat_intel import map_threat_intelligence

DEFAULT_PILOT_DIR = (
    Path(__file__).resolve().parents[2]
    / "datasets"
    / "reports"
    / "phase8"
    / "task_9_3_live_pilot"
)
OUT_DEFAULT = (
    Path(__file__).resolve().parents[2]
    / "datasets"
    / "reports"
    / "phase8"
    / "task_9_4_evidence_pipeline"
)

EXCLUDED_TOOLS = frozenset({"lynis_audit", "prowler_scan", "nikto_scan"})


def _cas_blob_path(obs_root: Path, sha256: str) -> Path:
    return obs_root / "cas" / sha256[:2] / sha256[2:4] / sha256


def verify_cas_artifact(obs_root: Path, sha256: str) -> dict[str, Any]:
    """Re-hash CAS blob and compare to declared SHA-256."""
    blob = _cas_blob_path(obs_root, sha256)
    manifest = Path(str(blob) + ".manifest.json")
    if not blob.is_file():
        return {
            "ok": False,
            "sha256": sha256,
            "error": "blob_missing",
            "path": str(blob),
        }
    h = hashlib.sha256()
    with blob.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    digest = h.hexdigest()
    match = digest == sha256
    manifest_sha = None
    if manifest.is_file():
        try:
            manifest_sha = json.loads(manifest.read_text(encoding="utf-8")).get("sha256")
        except json.JSONDecodeError:
            manifest_sha = None
    return {
        "ok": match and (manifest_sha is None or manifest_sha == sha256),
        "sha256": sha256,
        "computed_sha256": digest,
        "manifest_sha256": manifest_sha,
        "byte_size": blob.stat().st_size,
        "path": str(blob),
        "manifest_path": str(manifest) if manifest.is_file() else None,
    }


def load_successful_pilot_executions(pilot_dir: Path) -> list[dict[str, Any]]:
    """Load EXECUTIONS.json; keep only successful CAS-persisted pilot tools."""
    path = Path(pilot_dir) / "EXECUTIONS.json"
    rows = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for r in rows:
        tid = str(r.get("tool_id") or "")
        if tid in EXCLUDED_TOOLS:
            continue
        if not r.get("ok"):
            continue
        if not r.get("cas_persisted"):
            continue
        if not r.get("artifact_sha256") or not r.get("observation_id"):
            continue
        if not r.get("scanners_executed"):
            continue
        out.append(r)
    return out


def _read_sidecar_stdout(pilot_dir: Path, execution: dict[str, Any]) -> str:
    tid = execution["tool_id"]
    eid = execution["execution_id"]
    p = Path(pilot_dir) / "raw" / f"{tid}.{eid}.stdout.txt"
    if p.is_file():
        return p.read_text(encoding="utf-8", errors="replace")
    return str(execution.get("stdout_preview") or "")


def _parse_nmap_alerts(stdout: str, execution: dict[str, Any]) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    try:
        root = ET.fromstring(stdout)
    except ET.ParseError:
        # Fall back to pilot-recorded alert
        for a in execution.get("alerts") or []:
            alerts.append(dict(a))
        return alerts
    for host in root.findall("host"):
        addr = host.find("address")
        host_ip = addr.get("addr") if addr is not None else "127.0.0.1"
        for port in host.findall("./ports/port"):
            state = port.find("state")
            svc = port.find("service")
            portid = port.get("portid")
            proto = port.get("protocol")
            state_name = state.get("state") if state is not None else None
            if state_name != "open":
                continue
            alerts.append(
                {
                    "source": "nmap",
                    "type": "open_port",
                    "scanner_alert_id": f"nmap:{host_ip}:{proto}:{portid}",
                    "host": host_ip,
                    "port": int(portid) if portid and portid.isdigit() else portid,
                    "protocol": proto,
                    "service": svc.get("name") if svc is not None else None,
                    "state": state_name,
                    "confirmation": "SCANNER_REPORTED_NOT_CONFIRMED",
                }
            )
    return alerts


def _parse_zap_alerts(pilot_dir: Path, stdout: str, execution: dict[str, Any]) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    report = Path(pilot_dir) / "raw" / "zap_passive_report.json"
    payload = ""
    if report.is_file():
        payload = report.read_text(encoding="utf-8", errors="replace")
    elif stdout.strip().startswith("{"):
        payload = stdout
    obj: dict[str, Any] = {}
    if payload:
        try:
            obj = json.loads(payload)
        except json.JSONDecodeError:
            obj = {}
    for site in obj.get("site") or []:
        site_name = site.get("@name") or site.get("name") or LAB_TARGET
        for a in site.get("alerts") or []:
            plugin = str(a.get("pluginid") or a.get("pluginId") or "")
            name = a.get("alert") or a.get("name") or "zap_alert"
            # Prefer first instance URL if present
            url = a.get("url")
            instances = a.get("instances") or []
            if not url and instances:
                url = (instances[0] or {}).get("uri") or (instances[0] or {}).get("url")
            alerts.append(
                {
                    "source": "zap_passive",
                    "type": "web_alert",
                    "scanner_alert_id": f"zap:{plugin}:{name}:{url or site_name}",
                    "alert": name,
                    "pluginId": plugin,
                    "risk": a.get("riskdesc") or a.get("risk"),
                    "confidence": a.get("confidence"),
                    "url": url or site_name,
                    "cweid": a.get("cweid"),
                    "wascid": a.get("wascid"),
                    "confirmation": "SCANNER_REPORTED_NOT_CONFIRMED",
                }
            )
    if not alerts:
        for a in execution.get("alerts") or []:
            alerts.append(dict(a))
    return alerts


def _parse_nuclei_alerts(stdout: str, execution: dict[str, Any]) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = row.get("info") if isinstance(row.get("info"), dict) else {}
        tid = row.get("template-id") or row.get("templateID") or "unknown"
        matcher = row.get("matcher-name") or row.get("matcher_name") or ""
        matched = row.get("matched-at") or row.get("host") or LAB_TARGET
        alerts.append(
            {
                "source": "nuclei",
                "type": "template_match",
                "scanner_alert_id": f"nuclei:{tid}:{matcher}:{matched}",
                "template_id": tid,
                "matcher_name": matcher or None,
                "name": info.get("name") or tid,
                "severity": info.get("severity") or row.get("severity") or "info",
                "matched_at": matched,
                "confirmation": "SCANNER_REPORTED_NOT_CONFIRMED",
            }
        )
    if not alerts:
        for a in execution.get("alerts") or []:
            alerts.append(dict(a))
    return alerts


def _severity_from_alert(alert: dict[str, Any]) -> str:
    raw = str(alert.get("severity") or alert.get("risk") or "info").lower()
    if "critical" in raw:
        return "critical"
    if "high" in raw:
        return "high"
    if "medium" in raw or raw in {"2", "medium"}:
        return "medium"
    if "low" in raw or raw in {"1", "low"}:
        return "low"
    return "info"


def alert_to_unified_finding(alert: dict[str, Any], execution: dict[str, Any]) -> dict[str, Any]:
    tool_id = execution["tool_id"]
    scanner_id = alert.get("scanner_alert_id") or alert.get("finding_id") or uuid4().hex
    title = (
        alert.get("alert")
        or alert.get("name")
        or alert.get("template_id")
        or alert.get("type")
        or tool_id
    )
    target = (
        alert.get("url")
        or alert.get("matched_at")
        or alert.get("host")
        or (execution.get("arguments") or {}).get("target_url")
        or (execution.get("arguments") or {}).get("target")
        or LAB_TARGET
    )
    if alert.get("port") and not str(target).startswith("http"):
        target = f"{alert.get('host') or '127.0.0.1'}:{alert.get('port')}"
    finding_id = alert.get("finding_id") or f"ufind_{uuid4().hex[:12]}"
    return {
        "schema_version": "websec_unified_finding_v1.0.0",
        "finding_id": finding_id,
        "tool_name": tool_id,
        "tool_id": tool_id,
        "target": target,
        "endpoint": alert.get("url") or alert.get("matched_at"),
        "detection_type": alert.get("type") or "scanner_alert",
        "severity": _severity_from_alert(alert),
        "raw_evidence_reference": execution.get("artifact_sha256"),
        "observation_reference": execution.get("observation_id"),
        "execution_id": execution.get("execution_id"),
        "timestamp": execution.get("finished_at") or utc_now(),
        "confidence": "medium",
        "verification_status": "SCANNER_REPORTED",
        "scanner_reported_status": "SCANNER_REPORTED",
        "human_confirmed": False,
        "is_simulation": False,
        "title": title,
        "scanner_alert_id": scanner_id,
        "pluginId": alert.get("pluginId"),
        "template_id": alert.get("template_id"),
        "matcher_name": alert.get("matcher_name"),
        "details": alert,
        "provenance": {
            "execution_id": execution.get("execution_id"),
            "observation_id": execution.get("observation_id"),
            "artifact_sha256": execution.get("artifact_sha256"),
            "tool_id": tool_id,
            "scanner_alert_id": scanner_id,
        },
    }


def deduplicate_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Dedup only exact / demonstrably equivalent alerts; keep distinct matchers."""
    kept: list[dict[str, Any]] = []
    duplicates: list[dict[str, Any]] = []
    seen: dict[str, str] = {}

    def key(f: dict[str, Any]) -> str:
        return "|".join(
            [
                str(f.get("tool_id") or ""),
                str(f.get("scanner_alert_id") or ""),
                str(f.get("pluginId") or ""),
                str(f.get("template_id") or ""),
                str(f.get("matcher_name") or ""),
                str(f.get("title") or ""),
                str(f.get("endpoint") or f.get("target") or ""),
            ]
        )

    for f in findings:
        k = key(f)
        if k in seen:
            d = dict(f)
            d["verification_status"] = "DUPLICATE"
            d["duplicate_of"] = seen[k]
            d["dedupe_key"] = k
            duplicates.append(d)
            continue
        seen[k] = f["finding_id"]
        f2 = dict(f)
        f2["dedupe_key"] = k
        kept.append(f2)
    return {
        "n_input": len(findings),
        "n_kept": len(kept),
        "n_duplicates": len(duplicates),
        "findings": kept,
        "duplicates": duplicates,
    }


def build_provenance_links(findings: list[dict[str, Any]], cas_rows: list[dict[str, Any]]) -> dict[str, Any]:
    links = []
    for f in findings:
        links.append(
            {
                "finding_id": f.get("finding_id"),
                "observation_id": f.get("observation_reference"),
                "artifact_sha256": f.get("raw_evidence_reference"),
                "execution_id": f.get("execution_id"),
                "scanner_alert_id": f.get("scanner_alert_id"),
                "cas_verified": any(
                    c.get("sha256") == f.get("raw_evidence_reference") and c.get("ok")
                    for c in cas_rows
                ),
            }
        )
    return {
        "schema_version": "websec_phase9_4_provenance_links_v1.0.0",
        "n_links": len(links),
        "links": links,
    }


def enrich_graph_with_provenance(graph: dict[str, Any], provenance: dict[str, Any]) -> dict[str, Any]:
    g = dict(graph)
    nodes = list(g.get("nodes") or [])
    edges = list(g.get("edges") or [])
    node_ids = {n.get("node_id") for n in nodes}
    for link in provenance.get("links") or []:
        obs = link.get("observation_id")
        art = link.get("artifact_sha256")
        fid = link.get("finding_id")
        if obs:
            oid = f"obs_{obs}"
            if oid not in node_ids:
                nodes.append({"node_id": oid, "kind": "observation", "observation_id": obs})
                node_ids.add(oid)
            edges.append(
                {
                    "edge_id": f"e_{uuid4().hex[:8]}",
                    "source": f"fnode_{fid}",
                    "target": oid,
                    "relation": "observed_in",
                }
            )
        if art:
            aid = f"cas_{art[:16]}"
            if aid not in node_ids:
                nodes.append(
                    {
                        "node_id": aid,
                        "kind": "cas_artifact",
                        "artifact_sha256": art,
                        "cas_verified": link.get("cas_verified"),
                    }
                )
                node_ids.add(aid)
            if obs:
                edges.append(
                    {
                        "edge_id": f"e_{uuid4().hex[:8]}",
                        "source": f"obs_{obs}",
                        "target": aid,
                        "relation": "stored_as",
                    }
                )
    g["nodes"] = nodes
    g["edges"] = edges
    g["n_nodes"] = len(nodes)
    g["n_edges"] = len(edges)
    g["provenance_enriched"] = True
    return g


def build_blinded_human_review_queue(verification: dict[str, Any]) -> dict[str, Any]:
    """Blinded cases: no confirmation, no system prediction, evidence refs only."""
    cases = []
    for f in verification.get("findings") or []:
        case = {
            "case_id": f"case_{uuid4().hex[:10]}",
            "finding_id": f.get("finding_id"),
            "title": f.get("title"),
            "tool_id": f.get("tool_id"),
            "target": f.get("target"),
            "endpoint": f.get("endpoint"),
            "severity": f.get("severity"),
            "detection_type": f.get("detection_type"),
            "scanner_alert_id": f.get("scanner_alert_id"),
            "evidence_refs": {
                "observation_id": f.get("observation_reference"),
                "artifact_sha256": f.get("raw_evidence_reference"),
                "execution_id": f.get("execution_id"),
            },
            "review_prompt": (
                "Assess whether the linked evidence supports the scanner-reported "
                "condition. Do not treat scanner alerts as confirmed vulnerabilities."
            ),
            "allowed_labels": ["SUPPORTED", "NOT_SUPPORTED", "UNDETERMINED"],
            "blinded": True,
            "human_confirmed": False,
        }
        for bad in FORBIDDEN_BLIND_FIELDS:
            case.pop(bad, None)
        cases.append(case)
    # Also surface high-severity / explicit queue entries
    queue_ids = {q.get("finding_id") for q in (verification.get("human_review_queue") or [])}
    for c in cases:
        c["priority"] = "high" if c["finding_id"] in queue_ids else "normal"
        if str(c.get("severity") or "").lower() in {"high", "critical"}:
            c["priority"] = "high"
    return {
        "schema_version": "websec_phase9_4_blinded_review_queue_v1.0.0",
        "created_at": utc_now(),
        "n_cases": len(cases),
        "cases": cases,
        "note": "Blinded for human review. No finding is CONFIRMED.",
        "forbidden_fields_stripped": sorted(FORBIDDEN_BLIND_FIELDS),
    }


def run_live_evidence_pipeline(
    *,
    pilot_dir: Path | None = None,
    out_dir: Path | None = None,
) -> dict[str, Any]:
    pilot_dir = Path(pilot_dir or DEFAULT_PILOT_DIR)
    out_dir = Path(out_dir or OUT_DEFAULT)
    out_dir.mkdir(parents=True, exist_ok=True)
    if "sealed" in out_dir.parts:
        raise ValueError("refuses_sealed_evaluation_path")

    executions = load_successful_pilot_executions(pilot_dir)
    obs_root = pilot_dir / "obs"

    cas_rows = []
    for ex in executions:
        cas_rows.append(
            {
                "tool_id": ex.get("tool_id"),
                "execution_id": ex.get("execution_id"),
                "observation_id": ex.get("observation_id"),
                **verify_cas_artifact(obs_root, str(ex["artifact_sha256"])),
            }
        )

    # Fail closed if any successful execution fails CAS re-hash
    cas_failures = [c for c in cas_rows if not c.get("ok")]
    if cas_failures:
        pack = {
            "ok": False,
            "error": "cas_integrity_failed",
            "cas_integrity": cas_rows,
            "cas_failures": cas_failures,
        }
        (out_dir / "CAS_INTEGRITY.json").write_text(
            json.dumps(cas_rows, indent=2), encoding="utf-8"
        )
        (out_dir / "STATUS.md").write_text(
            "# Phase 9.4 STOPPED — CAS integrity failure\n", encoding="utf-8"
        )
        return pack

    raw_findings: list[dict[str, Any]] = []
    parse_log: list[dict[str, Any]] = []
    for ex in executions:
        stdout = _read_sidecar_stdout(pilot_dir, ex)
        tid = ex["tool_id"]
        if tid == "nmap_scan":
            alerts = _parse_nmap_alerts(stdout, ex)
        elif tid == "zap_passive_or_active":
            alerts = _parse_zap_alerts(pilot_dir, stdout, ex)
        elif tid == "nuclei_scan":
            alerts = _parse_nuclei_alerts(stdout, ex)
        else:
            alerts = list(ex.get("alerts") or [])
        parse_log.append({"tool_id": tid, "n_alerts": len(alerts), "execution_id": ex["execution_id"]})
        for a in alerts:
            raw_findings.append(alert_to_unified_finding(a, ex))

    dedup = deduplicate_findings(raw_findings)
    normalized = {
        "schema_version": "websec_phase9_4_normalized_findings_v1.0.0",
        "created_at": utc_now(),
        "source_pilot": str(pilot_dir),
        "n_findings": len(dedup["findings"]),
        "n_raw_before_dedup": len(raw_findings),
        "n_duplicates": dedup["n_duplicates"],
        "findings": dedup["findings"],
        "parse_log": parse_log,
        "lynis_prowler_excluded": True,
    }

    verification = verify_findings(normalized)
    # Preserve scanner-reported vs human-confirmed separation
    for f in verification.get("findings") or []:
        f["scanner_reported_status"] = "SCANNER_REPORTED"
        f["human_confirmed"] = False
        if f.get("verification_status") in {"HUMAN_CONFIRMED", "CONFIRMED"}:
            f["verification_status"] = "HUMAN_REVIEW_REQUIRED"
    verification["auto_human_confirmed"] = False
    verification["duplicates"] = list(verification.get("duplicates") or []) + list(
        dedup.get("duplicates") or []
    )
    verification["n_duplicates"] = len(verification["duplicates"])

    # Reject any finding without evidence (already handled) + unsupported titles
    for f in list(verification.get("findings") or []):
        if not f.get("observation_reference") or not f.get("raw_evidence_reference"):
            f["verification_status"] = "UNSUPPORTED_CLAIM"

    provenance = build_provenance_links(verification.get("findings") or [], cas_rows)
    graph = build_cross_domain_graph(verification)
    graph = enrich_graph_with_provenance(graph, provenance)
    threat = map_threat_intelligence(verification)
    blinded = build_blinded_human_review_queue(verification)

    auth = {
        "target_url": LAB_TARGET,
        "operator_id": "operator_phase93",
        "authorization_id": (executions[0].get("authorization_id") if executions else None),
        "approved_tool_ids": ["nmap_scan", "zap_passive_or_active", "nuclei_scan"],
        "allow_real_scanner_execution": True,
    }
    ooda = {
        "dry_run": False,
        "multi_step": len(executions) > 1,
        "executions": executions,
        "completed_tools": [e["tool_id"] for e in executions],
    }
    report = generate_security_report(
        objective="Phase 9.4 evidence pipeline over Phase 9.3 LIVE lab pilot",
        auth=auth,
        ooda=ooda,
        normalized=normalized,
        verification=verification,
        graph=graph,
        threat_intel=threat,
    )
    # LIVE-mode limitations override DRY_RUN boilerplate
    report["1_executive_summary"]["mode"] = "LIVE_PILOT_REPLAY"
    report["1_executive_summary"]["confirmed_vulnerabilities"] = 0
    report["11_limitations"] = [
        "Findings derived from Phase 9.3 LIVE pilot artifacts — scanners not re-run.",
        "Scanner-reported alerts are not confirmed vulnerabilities.",
        "Human confirmation remains human-only.",
        "Lynis and Prowler excluded.",
        "No GPU inference; LIVE gates not re-opened.",
        "Not production-ready.",
    ]

    # Synthetic auth events for CC from evidence pipeline (backend-originated)
    auth_events = []
    for ex in executions:
        auth_events.append(
            {
                "event_id": f"ev_{uuid4().hex[:10]}",
                "event_type": "observation.captured",
                "timestamp": ex.get("finished_at") or utc_now(),
                "payload": {
                    "execution_id": ex.get("execution_id"),
                    "observation_id": ex.get("observation_id"),
                    "artifact_sha256": ex.get("artifact_sha256"),
                    "tool_id": ex.get("tool_id"),
                    "source": "phase9_4_evidence_pipeline",
                },
            }
        )
    for f in verification.get("findings") or []:
        auth_events.append(
            {
                "event_id": f"ev_{uuid4().hex[:10]}",
                "event_type": "finding.created",
                "timestamp": utc_now(),
                "payload": {
                    "finding_id": f.get("finding_id"),
                    "tool_id": f.get("tool_id"),
                    "title": f.get("title"),
                    "verification_status": f.get("verification_status"),
                    "scanner_reported_status": "SCANNER_REPORTED",
                    "human_confirmed": False,
                    "observation_id": f.get("observation_reference"),
                    "artifact_sha256": f.get("raw_evidence_reference"),
                    "source": "phase9_4_evidence_pipeline",
                },
            }
        )

    cc = build_event_stream(
        auth_events=auth_events,
        ooda=ooda,
        verification=verification,
        report=report,
        assessment_activity=[],
    )

    pack = {
        "schema_version": "websec_phase9_4_evidence_pipeline_v1.0.0",
        "created_at": utc_now(),
        "ok": True,
        "pilot_dir": str(pilot_dir),
        "n_executions": len(executions),
        "cas_integrity": cas_rows,
        "cas_all_ok": all(c.get("ok") for c in cas_rows),
        "normalized": normalized,
        "deduplication": {
            "n_raw": dedup["n_input"],
            "n_kept": dedup["n_kept"],
            "n_duplicates": dedup["n_duplicates"],
            "duplicates": dedup["duplicates"],
        },
        "verification": {
            "n_verified_rows": verification.get("n_verified_rows"),
            "n_duplicates": verification.get("n_duplicates"),
            "n_rejected_unsupported": verification.get("n_rejected_unsupported"),
            "n_human_queue": verification.get("n_human_queue"),
            "auto_human_confirmed": False,
            "any_confirmed": False,
        },
        "provenance": provenance,
        "graph": {
            "n_nodes": graph.get("n_nodes"),
            "n_edges": graph.get("n_edges"),
            "n_correlations": graph.get("n_correlations"),
            "provenance_enriched": True,
        },
        "blinded_review": {"n_cases": blinded.get("n_cases")},
        "command_center": {
            "n_events": cc.get("n_events"),
            "n_backend_originated": cc.get("n_backend_originated"),
        },
        "honesty": {
            "scanners_rerun": False,
            "gpu_inference": False,
            "live_gates_opened": False,
            "http_requests": False,
            "any_finding_confirmed": False,
            "production_ready": False,
        },
    }

    artifacts = {
        "NORMALIZED_FINDINGS.json": normalized,
        "DEDUPLICATION.json": {
            "n_raw": dedup["n_input"],
            "n_kept": dedup["n_kept"],
            "n_duplicates": dedup["n_duplicates"],
            "duplicates": dedup["duplicates"],
            "kept_finding_ids": [f["finding_id"] for f in dedup["findings"]],
        },
        "CAS_INTEGRITY.json": cas_rows,
        "PROVENANCE_LINKS.json": provenance,
        "EVIDENCE_GRAPH.json": graph,
        "VERIFICATION.json": verification,
        "BLINDED_HUMAN_REVIEW_QUEUE.json": blinded,
        "SECURITY_REPORT.json": report,
        "CC_EVENT_STREAM.json": cc,
        "PIPELINE_RESULT.json": pack,
    }
    for name, obj in artifacts.items():
        (out_dir / name).write_text(json.dumps(obj, indent=2, default=str), encoding="utf-8")

    (out_dir / "STATUS.md").write_text(
        f"# Phase 9.4 — Real Evidence Pipeline\n\n"
        f"ok={pack['ok']}\n"
        f"n_findings={normalized['n_findings']}\n"
        f"n_duplicates={dedup['n_duplicates']}\n"
        f"cas_all_ok={pack['cas_all_ok']}\n"
        f"any_confirmed=false\n"
        f"scanners_rerun=false\n",
        encoding="utf-8",
    )
    (out_dir / "EVIDENCE_REPORT.md").write_text(
        _markdown(pack, normalized, dedup, cas_rows, blinded),
        encoding="utf-8",
    )
    return pack


def _markdown(
    pack: dict[str, Any],
    normalized: dict[str, Any],
    dedup: dict[str, Any],
    cas_rows: list[dict[str, Any]],
    blinded: dict[str, Any],
) -> str:
    lines = [
        "# Phase 9.4 — Real Evidence Pipeline Report",
        "",
        f"**Source:** `{pack.get('pilot_dir')}`",
        f"**Findings:** {normalized.get('n_findings')} "
        f"(raw {dedup.get('n_input')}, duplicates {dedup.get('n_duplicates')})",
        f"**CAS integrity:** all_ok={pack.get('cas_all_ok')}",
        f"**Confirmed vulnerabilities:** 0 (human-only)",
        "",
        "## CAS integrity",
        "",
    ]
    for c in cas_rows:
        lines.append(
            f"- `{c.get('tool_id')}` `{c.get('sha256')}` ok={c.get('ok')} "
            f"bytes={c.get('byte_size')}"
        )
    lines.extend(["", "## Sample findings (scanner-reported, not confirmed)", ""])
    for f in (normalized.get("findings") or [])[:15]:
        lines.append(
            f"- [{f.get('tool_id')}] {f.get('title')} "
            f"(sev={f.get('severity')}, obs={f.get('observation_reference')}, "
            f"sha={str(f.get('raw_evidence_reference') or '')[:12]}…)"
        )
    lines.extend(
        [
            "",
            f"## Blinded human review queue: {blinded.get('n_cases')} cases",
            "",
            "## Limitations",
            "",
            "- No scanners re-run; Phase 9.3 artifacts only",
            "- No finding marked CONFIRMED",
            "- Lynis/Prowler excluded",
            "- No GPU inference / LIVE gates",
        ]
    )
    return "\n".join(lines) + "\n"
