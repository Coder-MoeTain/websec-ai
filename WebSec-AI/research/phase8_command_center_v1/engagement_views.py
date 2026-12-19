"""Read-only engagement views for the Command Center.

These packs mirror ARTEX-style inventory/detail APIs for the authorized local lab.
They never start scanners, intercept traffic, or create pentest tasks.
"""

from __future__ import annotations

import csv
import io
from typing import Any

from research.phase8_command_center_v1 import service as svc

UNIQUE_ORDER = (
    "HUMAN_REVIEW_REQUIRED",
    "CORROBORATED",
    "SCANNER_ALERT",
    "CANDIDATE",
    "CONFIRMED",
    "REJECTED",
)


def _present(value: Any) -> bool:
    return value is not None and str(value).strip() != ""


def finding_id_of(row: dict[str, Any], fallback: str = "unknown") -> str:
    return str(
        row.get("normalized_finding_id")
        or row.get("finding_id")
        or row.get("original_finding_id")
        or fallback
    )


def title_of(row: dict[str, Any], fallback: str = "") -> str:
    if _present(row.get("normalized_title")):
        return str(row["normalized_title"])
    if _present(row.get("alert")):
        return str(row["alert"])
    if _present(row.get("title")):
        return str(row["title"])
    if _present(row.get("template_id")):
        return str(row["template_id"]).replace("-", " ").replace("_", " ")
    return fallback or finding_id_of(row)


def asset_of(row: dict[str, Any]) -> str:
    if _present(row.get("endpoint")):
        return str(row["endpoint"]).strip()
    if _present(row.get("asset")):
        return str(row["asset"]).strip()
    return "—"


def scanner_of(row: dict[str, Any]) -> str:
    return str(row.get("scanner") or row.get("scanner_source") or "—")


def severity_of(row: dict[str, Any]) -> str:
    raw = row.get("severity") or row.get("original_severity") or row.get("risk")
    return str(raw) if _present(raw) else "Not recorded"


def _finding_keys(row: dict[str, Any]) -> list[str]:
    keys: list[str] = []
    for key in ("finding_id", "original_finding_id", "normalized_finding_id"):
        if _present(row.get(key)):
            keys.append(str(row[key]))
    return keys


def _same_record(base: dict[str, Any], extra: dict[str, Any]) -> bool:
    if _present(base.get("normalized_finding_id")) and base.get("normalized_finding_id") == extra.get(
        "normalized_finding_id"
    ):
        return True
    shared = set(_finding_keys(base)) & set(_finding_keys(extra))
    if not shared:
        return False
    return title_of(base) == title_of(extra)


def _merge_fields(base: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for key, value in extra.items():
        if not _present(out.get(key)) and _present(value):
            out[key] = value
    return out


def unique_finding_rows() -> list[dict[str, Any]]:
    """Unique findings aligned with the Findings panel identity rules."""
    bundle = svc.findings_bundle()
    buckets = bundle.get("buckets") or {}
    seen: set[str] = set()
    seen_source: set[str] = set()
    rows: list[dict[str, Any]] = []
    for bucket in UNIQUE_ORDER:
        items = (buckets.get(bucket) or {}).get("items") or []
        for i, row in enumerate(items):
            if not isinstance(row, dict):
                continue
            if _present(row.get("normalized_finding_id")):
                identity = f"n:{row['normalized_finding_id']}"
            else:
                fid = row.get("finding_id") or row.get("original_finding_id") or f"{bucket}-{i}"
                identity = f"f:{fid}|{row.get('alert') or row.get('normalized_title') or row.get('title') or ''}|{row.get('endpoint') or row.get('asset') or ''}"
            if identity in seen:
                continue
            source_ids = [str(x) for x in (row.get("finding_id"), row.get("original_finding_id")) if x]
            if bucket == "SCANNER_ALERT" and any(sid in seen_source for sid in source_ids):
                continue
            seen.add(identity)
            seen_source.update(source_ids)
            if row.get("normalized_finding_id"):
                seen.add(f"n:{row['normalized_finding_id']}")
            rows.append({**row, "bucket": bucket})
    catalog: list[dict[str, Any]] = []
    for bucket, pack in buckets.items():
        for item in (pack or {}).get("items") or []:
            if isinstance(item, dict):
                catalog.append(item)
    merged: list[dict[str, Any]] = []
    for row in rows:
        current = dict(row)
        for extra in catalog:
            if _same_record(current, extra):
                current = _merge_fields(current, extra)
        current["bucket"] = row.get("bucket")
        merged.append(current)
    return merged


def _lab_target() -> str:
    return str(svc.assessment_snapshot().get("target_recorded") or "http://127.0.0.1:3000")


def stats_pack() -> dict[str, Any]:
    unique = unique_finding_rows()
    severity: dict[str, int] = {}
    for row in unique:
        key = severity_of(row)
        severity[key] = severity.get(key, 0) + 1
    tools = svc.tools_status(probe=False)
    executions = svc.executions()
    workspace = svc.workspace_pack()
    assets = assets_pack()
    snap = svc.assessment_snapshot()
    return {
        "ok": True,
        "read_only": True,
        "assessment_id": snap.get("assessment_id"),
        "status": snap.get("status"),
        "target": snap.get("target_recorded"),
        "n_findings_unique": len(unique),
        "n_confirmed": (svc.findings_bundle().get("buckets") or {}).get("CONFIRMED", {}).get("n", 0),
        "n_assets": assets["n_assets"],
        "n_tools": len(tools),
        "n_executions": len(executions),
        "n_workspace_files": workspace.get("n_entries", 0),
        "severity": severity,
        "note": "Counts are recorded lab observations. Scanner alerts are not confirmed vulnerabilities.",
    }


def tasks_pack() -> dict[str, Any]:
    snap = svc.assessment_snapshot()
    unique_n = len(unique_finding_rows())
    tasks: list[dict[str, Any]] = [
        {
            "id": snap.get("assessment_id"),
            "name": "Recorded Phase 8 lab pilot",
            "status": snap.get("status"),
            "mode": snap.get("mode"),
            "target": snap.get("target_recorded"),
            "n_executions": snap.get("n_executions") or len(svc.executions()),
            "n_findings": unique_n,
            "read_only": True,
            "creates_pentest_task": False,
        }
    ]
    try:
        from research.phase8_command_center_v1.live_session import STORE

        for session in STORE.list_sessions():
            sid = session.get("session_id")
            if not sid:
                continue
            tasks.append(
                {
                    "id": sid,
                    "name": "Live lab session",
                    "status": session.get("status"),
                    "mode": "LIVE_SESSION",
                    "target": session.get("target_url") or snap.get("target_recorded"),
                    "n_executions": session.get("n_executions") or len(session.get("executions") or []),
                    "n_findings": session.get("n_findings"),
                    "read_only": True,
                    "creates_pentest_task": False,
                }
            )
    except Exception:
        pass
    return {
        "tasks": tasks,
        "active": snap.get("assessment_id"),
        "note": "Recorded lab assessments only. This API does not create pentest tasks or start scanners.",
    }


def task_detail(task_id: str) -> dict[str, Any] | None:
    pack = tasks_pack()
    match = next((row for row in pack["tasks"] if str(row.get("id")) == str(task_id)), None)
    if not match:
        return None
    snap = svc.assessment_snapshot()
    if str(task_id) == str(snap.get("assessment_id")):
        return {
            "task": match,
            "assessment": snap,
            "findings": [
                {
                    "finding_id": finding_id_of(row),
                    "title": title_of(row),
                    "asset": asset_of(row),
                    "scanner": scanner_of(row),
                    "severity": severity_of(row),
                    "bucket": row.get("bucket"),
                }
                for row in unique_finding_rows()
            ],
            "assets": assets_pack()["assets"],
            "executions": svc.executions(),
            "coverage": coverage_pack(),
            "reports": svc.phase8_reports_pack(),
            "scope": task_scope(task_id),
            "goals": task_goals(task_id),
            "constraints": task_constraints(task_id),
            "outcome": task_outcome(task_id),
            "sessions": task_sessions(task_id),
            "retests": all_finding_retests(),
        }
    live = _live_session(str(task_id))
    if live:
        events = [_event_dict(ev) for ev in getattr(live, "events", [])]
        executions = []
        for rec in (getattr(live, "executions", {}) or {}).values():
            if hasattr(rec, "__dict__"):
                executions.append({k: v for k, v in rec.__dict__.items() if not k.startswith("_")})
            elif isinstance(rec, dict):
                executions.append(rec)
        return {
            "task": match,
            "session": live.to_status(),
            "events": events[-80:],
            "findings": list(getattr(live, "findings", []) or []),
            "executions": executions,
            "scope": task_scope(task_id),
            "goals": task_goals(task_id),
            "constraints": task_constraints(task_id),
            "outcome": task_outcome(task_id),
            "sessions": task_sessions(task_id),
            "note": "Live session detail is recorded status only. This API does not start scanners.",
        }
    return {"task": match, "note": "Live session detail is limited to recorded status fields."}


def findings_stats() -> dict[str, Any]:
    unique = unique_finding_rows()
    by_severity: dict[str, int] = {}
    by_scanner: dict[str, int] = {}
    by_bucket: dict[str, int] = {}
    for row in unique:
        by_severity[severity_of(row)] = by_severity.get(severity_of(row), 0) + 1
        by_scanner[scanner_of(row)] = by_scanner.get(scanner_of(row), 0) + 1
        bucket = str(row.get("bucket") or "CANDIDATE")
        by_bucket[bucket] = by_bucket.get(bucket, 0) + 1
    confirmed = (svc.findings_bundle().get("buckets") or {}).get("CONFIRMED", {}).get("n", 0)
    return {
        "n_unique": len(unique),
        "n_confirmed": confirmed,
        "by_severity": by_severity,
        "by_scanner": by_scanner,
        "by_bucket": by_bucket,
        "confirmed_rule": "Human verification required",
        "disclaimer": "Scanner-reported observations are not confirmed truth.",
    }


def findings_groups() -> dict[str, Any]:
    groups: dict[str, list[dict[str, Any]]] = {}
    for row in unique_finding_rows():
        asset = asset_of(row)
        if asset == "—":
            asset = _lab_target()
        groups.setdefault(asset, []).append(
            {
                "finding_id": finding_id_of(row),
                "title": title_of(row),
                "severity": severity_of(row),
                "scanner": scanner_of(row),
                "bucket": row.get("bucket"),
            }
        )
    return {
        "n_groups": len(groups),
        "groups": [
            {"asset": asset, "n": len(items), "items": items}
            for asset, items in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        ],
    }


def findings_asset_tree() -> dict[str, Any]:
    target = _lab_target()
    children: dict[str, dict[str, Any]] = {}
    for row in unique_finding_rows():
        asset = asset_of(row)
        if asset == "—":
            asset = target
        node = children.setdefault(asset, {"asset": asset, "n_findings": 0, "scanners": []})
        node["n_findings"] += 1
        scanner = scanner_of(row)
        if scanner != "—" and scanner not in node["scanners"]:
            node["scanners"].append(scanner)
    return {
        "root": target,
        "n_nodes": len(children),
        "nodes": sorted(children.values(), key=lambda n: (-int(n["n_findings"]), str(n["asset"]))),
    }


def _all_finding_items() -> list[dict[str, Any]]:
    bundle = svc.findings_bundle()
    items: list[dict[str, Any]] = []
    for bucket, pack in (bundle.get("buckets") or {}).items():
        for row in (pack or {}).get("items") or []:
            if isinstance(row, dict):
                items.append({**row, "bucket": bucket})
    return items


def finding_by_id(finding_id: str) -> dict[str, Any] | None:
    wanted = str(finding_id or "").strip()
    if not wanted:
        return None
    for row in unique_finding_rows() + _all_finding_items():
        ids = set(_finding_keys(row))
        ids.add(finding_id_of(row))
        if wanted in ids:
            return {
                "finding": row,
                "finding_id": finding_id_of(row),
                "title": title_of(row),
                "severity": severity_of(row),
                "asset": asset_of(row),
                "scanner": scanner_of(row),
                "report_markdown": finding_markdown(row),
                "lineage": finding_lineage(wanted),
            }
    return None


def finding_markdown(row: dict[str, Any]) -> str:
    fid = finding_id_of(row)
    return "\n".join(
        [
            f"# {title_of(row, fid)}",
            "",
            f"- Finding ID: {fid}",
            f"- Severity: {severity_of(row)}",
            f"- Asset: {asset_of(row)}",
            f"- Scanner: {scanner_of(row)}",
            f"- Status: {row.get('verification_status') or row.get('bucket') or 'NOT RECORDED'}",
            f"- Observation: {row.get('observation_id') or row.get('original_observation_ref') or 'NOT RECORDED'}",
            f"- Artifact: {row.get('artifact_sha256') or row.get('original_artifact_ref') or 'NOT RECORDED'}",
            f"- Execution: {row.get('scanner_execution_id') or 'NOT RECORDED'}",
            "",
            str(row.get("note") or "Scanner-reported observation, not confirmed truth."),
            "",
            "CONFIRMED status requires human verification.",
        ]
    )


def finding_lineage(finding_id: str) -> dict[str, Any]:
    graph = svc.evidence_graph_projection()
    wanted = str(finding_id)
    node_ids = {f"finding:{wanted}"}
    related_nodes: list[dict[str, Any]] = []
    related_edges: list[dict[str, Any]] = []
    for node in graph.get("nodes") or []:
        nid = str(node.get("id") or "")
        if nid in node_ids or wanted in nid:
            related_nodes.append(node)
            node_ids.add(nid)
    changed = True
    while changed:
        changed = False
        for edge in graph.get("edges") or []:
            src, dst = str(edge.get("from") or ""), str(edge.get("to") or "")
            if src in node_ids or dst in node_ids:
                if edge not in related_edges:
                    related_edges.append(edge)
                for nid in (src, dst):
                    if nid and nid not in node_ids:
                        node_ids.add(nid)
                        changed = True
    known = {str(n.get("id")) for n in related_nodes}
    for node in graph.get("nodes") or []:
        nid = str(node.get("id") or "")
        if nid in node_ids and nid not in known:
            related_nodes.append(node)
            known.add(nid)
    return {
        "finding_id": wanted,
        "nodes": related_nodes,
        "edges": related_edges,
        "note": "Lineage is derived from recorded observation/execution links only.",
    }


def findings_export(fmt: str = "json") -> dict[str, Any]:
    rows = unique_finding_rows()
    kind = (fmt or "json").strip().lower()
    if kind == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["finding_id", "title", "severity", "asset", "scanner", "status", "observation_id"])
        for row in rows:
            writer.writerow(
                [
                    finding_id_of(row),
                    title_of(row),
                    severity_of(row),
                    asset_of(row),
                    scanner_of(row),
                    row.get("verification_status") or row.get("bucket") or "",
                    row.get("observation_id") or "",
                ]
            )
        return {"format": "csv", "filename": "websec-findings.csv", "content": buf.getvalue(), "n": len(rows)}
    if kind in {"md", "markdown"}:
        parts = [finding_markdown(row) for row in rows]
        return {
            "format": "markdown",
            "filename": "websec-findings.md",
            "content": "\n\n---\n\n".join(parts),
            "n": len(rows),
        }
    return {"format": "json", "filename": "websec-findings.json", "items": rows, "n": len(rows)}


def assets_pack() -> dict[str, Any]:
    target = _lab_target()
    inventory: dict[str, dict[str, Any]] = {
        target: {"asset": target, "kind": "host", "findings": 0, "scanners": [], "statuses": []}
    }
    for row in unique_finding_rows():
        asset = asset_of(row)
        if asset == "—":
            asset = target
        kind = "host" if asset == target or asset.rstrip("/") == target.rstrip("/") else "endpoint"
        node = inventory.setdefault(
            asset, {"asset": asset, "kind": kind, "findings": 0, "scanners": [], "statuses": []}
        )
        node["findings"] += 1
        scanner = scanner_of(row)
        if scanner != "—" and scanner not in node["scanners"]:
            node["scanners"].append(scanner)
        status = str(row.get("verification_status") or row.get("bucket") or "")
        if status and status not in node["statuses"]:
            node["statuses"].append(status)
    assets = sorted(inventory.values(), key=lambda r: (-int(r["findings"]), str(r["asset"])))
    return {
        "n_assets": len(assets),
        "assets": assets,
        "target": target,
        "note": "Authorized lab assets derived from recorded findings. External recon and asset sync are out of scope.",
    }


def assets_counts() -> dict[str, Any]:
    pack = assets_pack()
    hosts = sum(1 for row in pack["assets"] if row.get("kind") == "host")
    endpoints = sum(1 for row in pack["assets"] if row.get("kind") == "endpoint")
    return {
        "n_assets": pack["n_assets"],
        "n_hosts": hosts,
        "n_endpoints": endpoints,
        "n_findings": sum(int(row.get("findings") or 0) for row in pack["assets"]),
    }


def asset_detail(asset: str) -> dict[str, Any]:
    wanted = (asset or "").strip() or _lab_target()
    related = []
    for row in unique_finding_rows():
        current = asset_of(row)
        if current == "—":
            current = _lab_target()
        if current == wanted:
            related.append(
                {
                    "finding_id": finding_id_of(row),
                    "title": title_of(row),
                    "severity": severity_of(row),
                    "scanner": scanner_of(row),
                    "bucket": row.get("bucket"),
                }
            )
    kind = "host" if wanted.rstrip("/") == _lab_target().rstrip("/") else "endpoint"
    return {
        "asset": wanted,
        "kind": kind,
        "n_findings": len(related),
        "findings": related,
        "target": _lab_target(),
    }


def coverage_pack() -> dict[str, Any]:
    tools = svc.tools_status(probe=False)
    executions = svc.executions()
    unique = unique_finding_rows()
    rows = []
    for tool in tools:
        tid = str(tool.get("tool_id") or "")
        rows.append(
            {
                "tool_id": tid,
                "name": tool.get("name") or tid,
                "status": tool.get("status"),
                "executions": sum(1 for ex in executions if ex.get("tool_id") == tid),
                "findings": sum(1 for row in unique if scanner_of(row) == tid),
            }
        )
    return {
        "tools": rows,
        "ledger": coverage_ledger(),
        "graph": coverage_graph(),
        "note": "Coverage is recorded tool activity, not vulnerability confirmation.",
    }


def coverage_ledger() -> list[dict[str, Any]]:
    target = _lab_target()
    ledger: dict[str, dict[str, Any]] = {}
    for row in unique_finding_rows():
        asset = asset_of(row)
        if asset == "—":
            asset = target
        node = ledger.setdefault(asset, {"asset": asset, "tools": [], "findings": 0})
        node["findings"] += 1
        scanner = scanner_of(row)
        if scanner != "—" and scanner not in node["tools"]:
            node["tools"].append(scanner)
    return sorted(ledger.values(), key=lambda r: (-int(r["findings"]), str(r["asset"])))


def coverage_graph() -> dict[str, Any]:
    snap = svc.assessment_snapshot()
    task_id = str(snap.get("assessment_id") or "asmt_lab")
    nodes = [{"id": f"task:{task_id}", "type": "Task", "label": task_id}]
    edges: list[dict[str, Any]] = []
    seen = {f"task:{task_id}"}
    for row in coverage_ledger():
        aid = f"asset:{row['asset']}"
        if aid not in seen:
            nodes.append({"id": aid, "type": "Asset", "label": row["asset"]})
            seen.add(aid)
        edges.append({"from": f"task:{task_id}", "to": aid, "rel": "covers"})
        for tool in row.get("tools") or []:
            tid = f"tool:{tool}"
            if tid not in seen:
                nodes.append({"id": tid, "type": "Tool", "label": tool})
                seen.add(tid)
            edges.append({"from": tid, "to": aid, "rel": "reported"})
    return {"nodes": nodes, "edges": edges}


def commands_pack(query: str = "", tool_id: str = "") -> dict[str, Any]:
    q = (query or "").strip().lower()
    wanted_tool = (tool_id or "").strip()
    rows = []
    for art in svc.executions():
        if wanted_tool and wanted_tool != "ALL" and art.get("tool_id") != wanted_tool:
            continue
        hay = " ".join(
            str(art.get(k) or "")
            for k in ("execution_id", "tool_id", "observation_id", "artifact_sha256", "status")
        ).lower()
        argv = art.get("argv") or []
        if argv:
            hay += " " + " ".join(str(x) for x in argv).lower()
        if q and q not in hay:
            continue
        rows.append(art)
    return {"n": len(rows), "commands": rows, "stats": commands_stats()}


def commands_stats() -> dict[str, Any]:
    executions = svc.executions()
    by_tool: dict[str, int] = {}
    nonzero = 0
    for art in executions:
        tid = str(art.get("tool_id") or "unknown")
        by_tool[tid] = by_tool.get(tid, 0) + 1
        if int(art.get("exit_code") or 0) != 0:
            nonzero += 1
    return {
        "n_executions": len(executions),
        "n_tools": len(by_tool),
        "n_nonzero_exit": nonzero,
        "by_tool": by_tool,
    }


def llm_records_pack(query: str = "") -> dict[str, Any]:
    q = (query or "").strip().lower()
    events = [
        ev
        for ev in (svc.activity_log_pack().get("events") or [])
        if str(ev.get("component_class") or "") == "MODEL"
    ]
    if q:
        events = [
            ev
            for ev in events
            if q in f"{ev.get('summary') or ''} {ev.get('tool_name') or ''} {ev.get('event_id') or ''}".lower()
        ]
    return {
        "n": len(events),
        "records": events,
        "note": "Read-only FROZEN model decision records. Raw completions are not retained when unrecorded.",
    }


def llm_record_detail(record_id: str) -> dict[str, Any] | None:
    wanted = str(record_id)
    for ev in llm_records_pack()["records"]:
        if str(ev.get("event_id")) == wanted or str(ev.get("seq")) == wanted:
            return {"record": ev}
    return None


def logs_pack(query: str = "", klass: str = "") -> dict[str, Any]:
    events = list(svc.activity_log_pack().get("events") or [])
    q = (query or "").strip().lower()
    wanted = (klass or "").strip()
    visible = []
    for ev in events:
        if wanted and wanted != "ALL" and str(ev.get("component_class") or "") != wanted:
            continue
        hay = f"{ev.get('summary') or ''} {ev.get('tool_name') or ''} {ev.get('component_class') or ''}".lower()
        if q and q not in hay:
            continue
        visible.append(ev)
    return {
        "n": len(visible),
        "events": visible,
        "classes": sorted({str(ev.get("component_class") or "") for ev in events if ev.get("component_class")}),
        "note": "Recorded lab activity only. This is not a live intercept or traffic log.",
    }


def notifications_pack() -> dict[str, Any]:
    notices: list[dict[str, Any]] = []
    auth = svc.load_authorization()
    if not auth.get("live_session_authorized"):
        notices.append(
            {
                "id": "lab-auth",
                "tone": "warn",
                "title": "Lab authorization required",
                "detail": "Live assessment stays blocked until an operator records approval for the local lab target.",
                "view": "approvals",
            }
        )
    tools = svc.tools_status(probe=False)
    missing = [t.get("name") or t.get("tool_id") for t in tools if t.get("status") == "NOT_INSTALLED"]
    if missing:
        notices.append(
            {
                "id": "tools-missing",
                "tone": "warn",
                "title": "Some tools are not installed",
                "detail": ", ".join(str(x) for x in missing[:8]),
                "view": "tools",
            }
        )
    review_n = sum(1 for row in unique_finding_rows() if row.get("bucket") == "HUMAN_REVIEW_REQUIRED")
    if review_n:
        notices.append(
            {
                "id": "human-review",
                "tone": "warn",
                "title": "Findings waiting for human review",
                "detail": f"{review_n} recorded finding(s) still need human verification.",
                "view": "findings",
            }
        )
    if not notices:
        notices.append(
            {
                "id": "lab-ok",
                "tone": "ok",
                "title": "Lab console ready",
                "detail": "Recorded findings stay unconfirmed until human verification.",
                "view": "command",
            }
        )
    return {"n": len(notices), "notices": notices}


def search_pack(query: str, limit: int = 40) -> dict[str, Any]:
    q = (query or "").strip().lower()
    hits: list[dict[str, Any]] = []
    if not q:
        return {"query": query, "n": 0, "hits": []}

    def add(kind: str, ident: str, title: str, view: str, extra: str = "") -> None:
        if len(hits) >= limit:
            return
        hay = f"{ident} {title} {extra}".lower()
        if q in hay:
            hits.append({"kind": kind, "id": ident, "title": title, "view": view, "detail": extra})

    for row in unique_finding_rows():
        add("finding", finding_id_of(row), title_of(row), "findings", f"{asset_of(row)} {scanner_of(row)}")
    for row in assets_pack()["assets"]:
        add("asset", str(row["asset"]), str(row["asset"]), "assets", f"{row.get('findings')} findings")
    for art in svc.executions():
        add(
            "execution",
            str(art.get("execution_id")),
            str(art.get("tool_id")),
            "executions",
            str(art.get("observation_id") or ""),
        )
    for tool in svc.tools_status(probe=False):
        add("tool", str(tool.get("tool_id")), str(tool.get("name") or tool.get("tool_id")), "tools", str(tool.get("status") or ""))
    for entry in (svc.workspace_pack().get("entries") or []):
        add("file", str(entry.get("path")), str(entry.get("name") or entry.get("path")), "workspace", str(entry.get("kind") or ""))
    for task in tasks_pack()["tasks"]:
        add("task", str(task.get("id")), str(task.get("name")), "tasks", str(task.get("target") or ""))
    return {"query": query, "n": len(hits), "hits": hits}


def _event_dict(ev: Any) -> dict[str, Any]:
    if hasattr(ev, "model_dump"):
        return ev.model_dump()
    if hasattr(ev, "dict"):
        return ev.dict()
    if isinstance(ev, dict):
        return ev
    return {"summary": str(ev)}


def _live_session(session_id: str) -> Any:
    try:
        from research.phase8_command_center_v1.live_session import STORE

        return STORE.get(session_id)
    except Exception:
        return None


def _iter_live_events() -> list[tuple[Any, dict[str, Any]]]:
    rows: list[tuple[Any, dict[str, Any]]] = []
    try:
        from research.phase8_command_center_v1.live_session import STORE

        for status in STORE.list_sessions():
            sess = STORE.get(str(status.get("session_id") or ""))
            if not sess:
                continue
            for ev in getattr(sess, "events", []) or []:
                rows.append((sess, _event_dict(ev)))
    except Exception:
        return []
    return rows


def finding_retests(finding_id: str) -> dict[str, Any]:
    wanted = str(finding_id or "").strip()
    items: list[dict[str, Any]] = []
    for sess, ev in _iter_live_events():
        payload = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
        fid = str(payload.get("finding_id") or ev.get("finding_id") or "")
        if wanted and fid and fid != wanted and wanted not in fid:
            continue
        if ev.get("event_type") not in {"finding.recheck_requested", "tool.execution_completed", "tool.execution_failed"}:
            if payload.get("mode") not in {"recheck", "finding_recheck", "auto_recheck"}:
                continue
        if wanted and not fid and wanted not in str(ev):
            continue
        items.append(
            {
                "session_id": getattr(sess, "session_id", None),
                "seq": ev.get("seq"),
                "event_type": ev.get("event_type"),
                "tool_id": ev.get("tool_id") or payload.get("tool_id"),
                "finding_id": fid or wanted,
                "timestamp": ev.get("timestamp"),
                "status": payload.get("status") or ev.get("event_type"),
                "confirmed": False,
            }
        )
    return {
        "finding_id": wanted,
        "n": len(items),
        "retests": items,
        "note": "Recorded lab rechecks only. A recheck never auto-confirms a finding.",
    }


def all_finding_retests() -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    for sess, ev in _iter_live_events():
        payload = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
        if ev.get("event_type") != "finding.recheck_requested" and payload.get("mode") not in {
            "recheck",
            "finding_recheck",
            "auto_recheck",
        }:
            continue
        items.append(
            {
                "session_id": getattr(sess, "session_id", None),
                "seq": ev.get("seq"),
                "event_type": ev.get("event_type"),
                "tool_id": ev.get("tool_id") or payload.get("tool_id"),
                "finding_id": payload.get("finding_id"),
                "timestamp": ev.get("timestamp"),
                "status": payload.get("status") or ev.get("event_type"),
                "confirmed": False,
            }
        )
    return {"n": len(items), "retests": items, "note": "Recorded lab rechecks only."}


def active_finding_retests() -> dict[str, Any]:
    active: list[dict[str, Any]] = []
    try:
        from research.phase8_command_center_v1.live_session import STORE

        for status in STORE.list_sessions():
            if str(status.get("status") or "") == "RUNNING" and str(status.get("current_tool") or ""):
                sess = STORE.get(str(status.get("session_id") or ""))
                last = None
                if sess:
                    for ev in reversed(getattr(sess, "events", []) or []):
                        data = _event_dict(ev)
                        payload = data.get("payload") if isinstance(data.get("payload"), dict) else {}
                        if data.get("event_type") == "finding.recheck_requested" or payload.get("mode") in {
                            "recheck",
                            "finding_recheck",
                        }:
                            last = data
                            break
                if last:
                    payload = last.get("payload") if isinstance(last.get("payload"), dict) else {}
                    active.append(
                        {
                            "session_id": status.get("session_id"),
                            "finding_id": payload.get("finding_id"),
                            "tool_id": status.get("current_tool") or payload.get("tool_id"),
                            "status": status.get("status"),
                        }
                    )
    except Exception:
        pass
    return {"n": len(active), "retests": active, "note": "Active rechecks never auto-confirm findings."}


def logs_history(
    *,
    query: str = "",
    klass: str = "",
    limit: int = 80,
    offset: int = 0,
) -> dict[str, Any]:
    pack = logs_pack(query=query, klass=klass)
    events = list(pack.get("events") or [])
    start = max(0, int(offset))
    size = max(1, min(int(limit), 200))
    page = events[start : start + size]
    return {
        "n": len(events),
        "offset": start,
        "limit": size,
        "events": page,
        "classes": pack.get("classes") or [],
        "note": pack.get("note"),
    }


def activity_detail(seq: int) -> dict[str, Any] | None:
    wanted = int(seq)
    for ev in svc.activity_log_pack().get("events") or []:
        if int(ev.get("seq") or 0) == wanted:
            return {"event": ev, "source": "recorded_activity_log"}
    for sess, ev in _iter_live_events():
        if int(ev.get("seq") or 0) == wanted:
            return {"event": ev, "session_id": getattr(sess, "session_id", None), "source": "live_session"}
    return None


def _require_task(task_id: str) -> dict[str, Any] | None:
    pack = tasks_pack()
    return next((row for row in pack["tasks"] if str(row.get("id")) == str(task_id)), None)


def task_scope(task_id: str) -> dict[str, Any] | None:
    if not _require_task(task_id):
        return None
    auth = svc.load_authorization()
    target = _lab_target()
    return {
        "task_id": task_id,
        "target": target,
        "approved_urls": auth.get("approved_urls") or [target],
        "approved_ports": auth.get("approved_ports") or [3000],
        "read_only": True,
        "note": "Scope is the authorized local lab. External recon is out of scope.",
    }


def task_goals(task_id: str) -> dict[str, Any] | None:
    if not _require_task(task_id):
        return None
    return {
        "task_id": task_id,
        "goals": [
            {
                "id": "lab-observe",
                "title": "Record authorized lab scanner observations",
                "status": "recorded",
            },
            {
                "id": "human-verify",
                "title": "Keep findings unconfirmed until human verification",
                "status": "required",
            },
        ],
        "note": "Goals are defensive lab research goals, not exploit objectives.",
    }


def task_constraints(task_id: str) -> dict[str, Any] | None:
    if not _require_task(task_id):
        return None
    return {
        "task_id": task_id,
        "constraints": [
            "Authorized target is http://127.0.0.1:3000 only",
            "No shell, exploit, brute force, DoS, intercept, or traffic rewrite",
            "Scanner start from Command Center remains forbidden",
            "FROZEN adapter weights stay frozen",
        ],
        "denied": [
            "external targets",
            "other ports",
            "shell",
            "exploit",
            "brute force",
            "DoS",
            "destructive",
            "intrusive",
        ],
        "note": "Constraints are fail-closed lab policy.",
    }


def task_outcome(task_id: str) -> dict[str, Any] | None:
    match = _require_task(task_id)
    if not match:
        return None
    snap = svc.assessment_snapshot()
    unique = unique_finding_rows()
    return {
        "task_id": task_id,
        "status": match.get("status"),
        "n_findings_unique": len(unique),
        "n_confirmed": (svc.findings_bundle().get("buckets") or {}).get("CONFIRMED", {}).get("n", 0),
        "n_executions": match.get("n_executions") or snap.get("n_executions"),
        "target": match.get("target") or snap.get("target_recorded"),
        "note": "Outcome is recorded lab observation status. Scanner alerts are not confirmed vulnerabilities.",
    }


def task_sessions(task_id: str) -> dict[str, Any] | None:
    if not _require_task(task_id):
        return None
    sessions = []
    try:
        from research.phase8_command_center_v1.live_session import STORE

        sessions = STORE.list_sessions()
    except Exception:
        sessions = []
    return {
        "task_id": task_id,
        "n": len(sessions),
        "sessions": sessions,
        "note": "Sessions are local lab records. Creating a pentest task is not supported here.",
    }


def task_asset_refs(task_id: str) -> dict[str, Any] | None:
    if not _require_task(task_id):
        return None
    assets = assets_pack()
    return {
        "task_id": task_id,
        "n": assets["n_assets"],
        "assets": [{"asset": row["asset"], "kind": row.get("kind"), "findings": row.get("findings")} for row in assets["assets"]],
    }


def audit_pack() -> dict[str, Any]:
    auth = svc.load_authorization()
    events = list(svc.activity_log_pack().get("events") or [])
    return {
        "read_only": True,
        "authorization": {
            "live_session_authorized": auth.get("live_session_authorized"),
            "approval_ref": auth.get("approval_ref"),
            "approved_urls": auth.get("approved_urls") or [],
            "note": auth.get("note"),
        },
        "n_activity_events": len(events),
        "n_findings_unique": len(unique_finding_rows()),
        "n_confirmed": (svc.findings_bundle().get("buckets") or {}).get("CONFIRMED", {}).get("n", 0),
        "recent": events[-12:],
        "note": "Audit pack is recorded lab authorization and activity. It does not include intercept or credential stores.",
    }


def report_pack() -> dict[str, Any]:
    exported = findings_export("md")
    return {
        "read_only": True,
        "stats": stats_pack(),
        "phase8": svc.phase8_reports_pack(),
        "findings_markdown": exported.get("content"),
        "n_findings": exported.get("n"),
        "note": "Report pack is recorded lab evidence. Findings stay unconfirmed until human verification.",
    }


def llm_context_summary() -> dict[str, Any]:
    records = llm_records_pack()
    model = svc.model_status()
    return {
        "n_records": records.get("n", 0),
        "tokens": "NOT RECORDED",
        "prompt_tokens": "NOT RECORDED",
        "completion_tokens": "NOT RECORDED",
        "model": {
            "base": model.get("base"),
            "adapter": model.get("adapter"),
            "frozen": model.get("frozen"),
        },
        "note": "FROZEN decision records do not retain raw completions or token usage when unrecorded.",
    }


def llm_records_by_model() -> dict[str, Any]:
    records = llm_records_pack()
    model = svc.model_status()
    return {
        "models": [
            {
                "model": f"{model.get('base')} + {model.get('adapter')}",
                "n_records": records.get("n", 0),
                "tokens": "NOT RECORDED",
            }
        ]
    }


def chat_mentions(query: str = "", limit: int = 20) -> dict[str, Any]:
    q = (query or "").strip().lower().lstrip("@")
    hits: list[dict[str, Any]] = []
    for row in unique_finding_rows():
        title = title_of(row)
        ident = finding_id_of(row)
        if q and q not in f"{ident} {title} {asset_of(row)}".lower():
            continue
        hits.append({"kind": "finding", "id": ident, "title": title, "view": "findings"})
        if len(hits) >= limit:
            break
    if len(hits) < limit:
        for row in assets_pack()["assets"]:
            asset = str(row["asset"])
            if q and q not in asset.lower():
                continue
            hits.append({"kind": "asset", "id": asset, "title": asset, "view": "assets"})
            if len(hits) >= limit:
                break
    return {"query": query, "n": len(hits), "mentions": hits}


def agents_catalog() -> dict[str, Any]:
    return {
        "agents": [
            {
                "key": "websec-passive",
                "name": "WebSec passive lab agent",
                "mode": "PASSIVE",
                "active_scan": False,
                "note": "Read-only defensive analysis for the authorized lab.",
            },
            {
                "key": "foundation-dry-run",
                "name": "Agent foundation dry-run",
                "mode": "DRY_RUN",
                "active_scan": False,
                "note": "Foundation tools stay dry-run. Arbitrary shell is disabled.",
            },
        ],
        "note": "Pentest planner/worker agents are not enabled.",
    }


def agent_detail(key: str) -> dict[str, Any] | None:
    for row in agents_catalog()["agents"]:
        if row["key"] == key:
            return {"agent": row}
    return None


def tool_detail(tool_id: str) -> dict[str, Any] | None:
    wanted = str(tool_id or "").strip()
    for tool in svc.tools_status(probe=False):
        if str(tool.get("tool_id")) == wanted:
            executions = [ex for ex in svc.executions() if ex.get("tool_id") == wanted]
            return {
                "tool": tool,
                "n_executions": len(executions),
                "executions": executions[:12],
                "note": "Tool detail is recorded catalog status. This API does not start the tool.",
            }
    return None


def notify_meta() -> dict[str, Any]:
    return {
        "channels": [{"id": "local", "kind": "in_app", "enabled": True}],
        "telegram": False,
        "chat_bridge_control": False,
        "note": "Notifications stay in the local Command Center. External chat-app pentest control is not enabled.",
    }


def conversations_pack() -> dict[str, Any]:
    return {
        "n": 0,
        "conversations": [],
        "storage": "browser_local",
        "note": "Command Center chat history stays in the local browser. Server-side pentest conversations are not stored.",
    }
