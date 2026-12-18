"""Build Evidence Graph from real Phase 7.4 lab artifacts (read-only on sources)."""

from __future__ import annotations

import base64
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from research.evidence_graph_v1.graph import EvidenceGraph
from research.evidence_graph_v1.ids import evidence_fingerprint, stable_id
from research.evidence_graph_v1.identity import (
    AlertRecord,
    MergeDecision,
    nuclei_summary,
    parse_nikto_alerts,
    parse_nmap_alerts,
    parse_nuclei_alerts,
    parse_zap_alerts,
)
from research.evidence_graph_v1.schemas import (
    NORMALIZATION_VERSION,
    SCHEMA_VERSION,
    GraphNode,
    NodeType,
    ProvenanceBlock,
    RelType,
)
from research.observation_layer_v1.schemas import utc_now


DEFAULT_REPORT = (
    Path(__file__).resolve().parents[2]
    / "datasets"
    / "reports"
    / "phase7"
    / "real_scanner_lab_run_01"
)
DEFAULT_OBS = (
    Path(__file__).resolve().parents[2]
    / "datasets"
    / "artifacts"
    / "observation_layer_v1"
    / "phase74_lab_run_01"
)
DEFAULT_POST_AUDIT = (
    Path(__file__).resolve().parents[2]
    / "datasets"
    / "reports"
    / "phase7"
    / "task_7_4_post_audit"
)


def _load_envelope(obs_root: Path, artifact_ref: str) -> dict[str, Any]:
    sha = artifact_ref.removeprefix("cas:sha256:").lower()
    path = obs_root / "cas" / sha[:2] / sha[2:4] / sha
    if not path.is_file():
        raise FileNotFoundError(f"missing_cas_blob:{path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _stdout_from_envelope(env: dict[str, Any]) -> str:
    if env.get("stdout_utf8"):
        return env["stdout_utf8"]
    if env.get("stdout_b64"):
        return base64.b64decode(env["stdout_b64"]).decode("utf-8", errors="replace")
    return ""


def _asset_nodes(g: EvidenceGraph, target: str, host: str, port: int, created: str) -> tuple[str, str, str]:
    asset_id = stable_id("asset", host, port)
    g.upsert_node(
        GraphNode(
            node_id=asset_id,
            node_type=NodeType.Asset,
            attributes={"asset_key": f"{host}:{port}", "host": host, "port": port, "scheme": "http"},
            provenance=ProvenanceBlock(graph_created_at=created, notes=["derived_from_phase74_target"]),
        )
    )
    svc_id = stable_id("svc", host, port, "tcp")
    g.upsert_node(
        GraphNode(
            node_id=svc_id,
            node_type=NodeType.Service,
            attributes={"service_key": f"tcp/{port}", "protocol": "tcp", "product": None},
            provenance=ProvenanceBlock(graph_created_at=created),
        )
    )
    g.add_edge(RelType.OBSERVED_ON, svc_id, asset_id, attributes={"role": "runs_on"})
    ep_id = stable_id("ep", target.rstrip("/"))
    parsed = urlparse(target)
    g.upsert_node(
        GraphNode(
            node_id=ep_id,
            node_type=NodeType.Endpoint,
            attributes={"url": target, "method": None, "path": parsed.path or "/"},
            provenance=ProvenanceBlock(graph_created_at=created),
        )
    )
    g.add_edge(RelType.OBSERVED_ON, ep_id, asset_id, attributes={"role": "hosted_on"})
    return asset_id, svc_id, ep_id


def _endpoint_for(g: EvidenceGraph, url: str | None, fallback_ep: str, created: str, asset_id: str) -> str:
    if not url:
        return fallback_ep
    # Normalize host:port form
    if "://" not in url and ":" in url and not url.startswith("/"):
        # e.g. 127.0.0.1:3000
        return asset_id  # point observation at asset
    key = url.split("?")[0].rstrip("/") or url
    ep_id = stable_id("ep", key)
    if g.get_node(ep_id) is None:
        parsed = urlparse(url if "://" in url else f"http://{url}")
        g.upsert_node(
            GraphNode(
                node_id=ep_id,
                node_type=NodeType.Endpoint,
                attributes={"url": url, "method": None, "path": parsed.path or "/"},
                provenance=ProvenanceBlock(graph_created_at=created),
            )
        )
        g.add_edge(RelType.OBSERVED_ON, ep_id, asset_id, attributes={"role": "hosted_on"})
    return ep_id


def build_phase74_graph(
    *,
    report_dir: Path | None = None,
    obs_root: Path | None = None,
    post_audit_dir: Path | None = None,
) -> tuple[EvidenceGraph, dict[str, Any]]:
    report_dir = report_dir or DEFAULT_REPORT
    obs_root = obs_root or DEFAULT_OBS
    post_audit_dir = post_audit_dir or DEFAULT_POST_AUDIT
    created = utc_now()

    exec_path = report_dir / "execution_records.json"
    records_doc = json.loads(exec_path.read_text(encoding="utf-8"))
    target = records_doc.get("target") or "http://127.0.0.1:3000"
    approval = records_doc.get("approval_ref")
    records = records_doc.get("records") or []

    host = "127.0.0.1"
    port = 3000
    parsed = urlparse(target)
    if parsed.hostname:
        host = parsed.hostname
    if parsed.port:
        port = parsed.port

    g = EvidenceGraph()
    g.meta = {
        "schema_version": SCHEMA_VERSION,
        "normalization_version": NORMALIZATION_VERSION,
        "source_experiment": str(report_dir),
        "obs_root": str(obs_root),
        "target": target,
        "approval_ref": approval,
        "graph_created_at": created,
        "fixture": False,
        "uses_real_phase74_artifacts": True,
    }

    asmt_id = "asmt_phase74_lab_run_01"
    asmt_node = stable_id("asmt", asmt_id)
    g.upsert_node(
        GraphNode(
            node_id=asmt_node,
            node_type=NodeType.AssessmentRun,
            attributes={
                "assessment_id": asmt_id,
                "target": target,
                "approval_ref": approval,
                "experiment_label": "real_scanner_lab_run_01",
            },
            provenance=ProvenanceBlock(graph_created_at=created, producer="evidence_graph_v1.builder"),
        )
    )
    asset_id, svc_id, root_ep = _asset_nodes(g, target, host, port, created)

    merge_log: list[dict[str, Any]] = []
    nuclei_meta: dict[str, Any] = {}
    # Map finding_identity_key -> candidate finding node id
    finding_nodes: dict[str, str] = {}
    # Map alert_key -> node id
    alert_nodes: dict[str, str] = {}
    # Canonical alert for exact duplicates
    canonical_alert: dict[str, str] = {}

    real_records = [r for r in records if r.get("classification") == "REAL_LAB_EXECUTION"]

    for rec in records:
        tool_id = rec.get("tool_id")
        exec_node = stable_id("exec", asmt_id, tool_id, rec.get("artifact_sha256") or rec.get("classification"))
        g.upsert_node(
            GraphNode(
                node_id=exec_node,
                node_type=NodeType.ToolExecution,
                attributes={
                    "tool_id": tool_id,
                    "classification": rec.get("classification"),
                    "version": rec.get("version"),
                    "exit_code": rec.get("exit_code"),
                    "started_at": rec.get("started_at"),
                    "completed_at": rec.get("completed_at"),
                    "argv": rec.get("argv") or [],
                    "is_mock": bool(rec.get("is_mock")),
                    "receipt_status": rec.get("receipt_status"),
                    "reason": rec.get("reason"),
                },
                provenance=ProvenanceBlock(
                    source_execution_id=exec_node,
                    artifact_ref=rec.get("artifact_ref"),
                    artifact_sha256=rec.get("artifact_sha256"),
                    observation_id=rec.get("observation_id"),
                    graph_created_at=created,
                ),
            )
        )
        g.add_edge(RelType.EXECUTED_BY, asmt_node, exec_node)
        g.add_edge(RelType.TARGETED, exec_node, asset_id, attributes={"target": target})

        if rec.get("classification") != "REAL_LAB_EXECUTION":
            continue

        artifact_ref = rec.get("artifact_ref")
        sha = rec.get("artifact_sha256")
        if not artifact_ref or not sha:
            raise RuntimeError(f"REAL execution missing artifact: {tool_id}")

        art_node = stable_id("art", sha)
        env = _load_envelope(obs_root, artifact_ref)
        stdout = _stdout_from_envelope(env)
        g.upsert_node(
            GraphNode(
                node_id=art_node,
                node_type=NodeType.EvidenceArtifact,
                attributes={
                    "artifact_ref": artifact_ref,
                    "sha256": sha,
                    "byte_size": len(base64.b64decode(env.get("stdout_b64") or "")) if env.get("stdout_b64") else len(stdout.encode()),
                    "media_hint": "application/json" if tool_id.startswith("zap") or tool_id.startswith("nuclei") else "text/plain",
                    "envelope_classification": env.get("classification"),
                },
                provenance=ProvenanceBlock(
                    artifact_ref=artifact_ref,
                    artifact_sha256=sha,
                    observation_id=rec.get("observation_id"),
                    source_execution_id=exec_node,
                    evidence_fingerprint=evidence_fingerprint(stdout[:8192]),
                    graph_created_at=created,
                ),
            )
        )
        g.add_edge(RelType.DERIVED_FROM, art_node, exec_node, attributes={"role": "captured_from"})

        obs_id = rec.get("observation_id")
        if obs_id:
            obs_node = stable_id("obs", obs_id)
            g.upsert_node(
                GraphNode(
                    node_id=obs_node,
                    node_type=NodeType.Observation,
                    attributes={"observation_id": obs_id, "tool_id": tool_id},
                    provenance=ProvenanceBlock(
                        observation_id=obs_id,
                        artifact_ref=artifact_ref,
                        artifact_sha256=sha,
                        source_execution_id=exec_node,
                        graph_created_at=created,
                    ),
                )
            )
            g.add_edge(RelType.DERIVED_FROM, obs_node, art_node, attributes={"role": "observation_of"})
            g.add_edge(RelType.DERIVED_FROM, obs_node, exec_node, attributes={"role": "from_execution"})
            g.add_edge(RelType.OBSERVED_ON, obs_node, asset_id)

        # Parse alerts
        decisions: list[MergeDecision] = []
        if tool_id == "nmap_scan":
            alerts = parse_nmap_alerts(stdout, host, port)
        elif tool_id == "zap_passive_or_active":
            alerts = parse_zap_alerts(stdout)
        elif tool_id == "nuclei_scan":
            alerts, decisions = parse_nuclei_alerts(stdout)
            nuclei_meta = nuclei_summary(alerts, decisions)
        elif tool_id == "nikto_scan":
            alerts = parse_nikto_alerts(stdout, target)
        else:
            alerts = []

        for d in decisions:
            merge_log.append(asdict(d))

        # First pass: create all ScannerAlert nodes
        for alert in alerts:
            a_node = stable_id("salert", alert.alert_key)
            alert_nodes[alert.alert_key] = a_node
            prov = ProvenanceBlock(
                source_execution_id=exec_node,
                artifact_ref=artifact_ref,
                artifact_sha256=sha,
                observation_id=obs_id,
                evidence_span=f"line:{alert.line_index}",
                evidence_fingerprint=alert.line_fingerprint,
                normalization_version=NORMALIZATION_VERSION,
                graph_created_at=created,
                notes=[f"identity_basis={alert.identity_basis}"],
            )
            g.upsert_node(
                GraphNode(
                    node_id=a_node,
                    node_type=NodeType.ScannerAlert,
                    attributes={
                        "scanner": alert.scanner,
                        "alert_key": alert.alert_key,
                        "title": alert.title,
                        "severity": alert.severity,
                        "confidence": alert.confidence,
                        "plugin_or_template": alert.plugin_or_template,
                        "matcher_name": alert.matcher_name,
                        "affected_url": alert.affected_url,
                        "raw_line_index": alert.line_index,
                        "is_exact_duplicate": False,
                        "identity_basis": alert.identity_basis,
                        "identity_tuple": list(alert.identity_tuple),
                        "evidence_snippet": alert.evidence_snippet[:400],
                        **{k: v for k, v in (alert.attributes or {}).items() if k not in {"extracted_results"}},
                    },
                    provenance=prov,
                )
            )
            g.add_edge(RelType.DERIVED_FROM, a_node, exec_node)
            g.add_edge(RelType.DERIVED_FROM, a_node, art_node)
            if obs_id:
                g.add_edge(RelType.DERIVED_FROM, a_node, stable_id("obs", obs_id))
            ep = _endpoint_for(g, alert.affected_url, root_ep, created, asset_id)
            g.add_edge(RelType.OBSERVED_ON, a_node, ep if ep != asset_id else asset_id)

        # Apply merge decisions (DUPLICATE_OF / RELATED_TO)
        for d in decisions:
            if d.kind == "exact_duplicate" and d.secondary_alert_key:
                src = alert_nodes[d.secondary_alert_key]
                dst = alert_nodes[d.primary_alert_key]
                canonical_alert[d.secondary_alert_key] = d.primary_alert_key
                g.nodes[src].attributes["is_exact_duplicate"] = True
                g.add_edge(
                    RelType.DUPLICATE_OF,
                    src,
                    dst,
                    attributes={"justification": d.justification, "decision_id": d.decision_id},
                    extra_key=d.decision_id,
                )
            elif d.kind == "related_family" and d.secondary_alert_key:
                src = alert_nodes[d.primary_alert_key]
                dst = alert_nodes[d.secondary_alert_key]
                g.add_edge(
                    RelType.RELATED_TO,
                    src,
                    dst,
                    attributes={"justification": d.justification, "decision_id": d.decision_id, "kind": "template_family"},
                    extra_key=d.decision_id,
                )

        # Create CandidateFindings for non-duplicate alerts (canonical only)
        for alert in alerts:
            if alert.alert_key in canonical_alert:
                # still link finding via primary later
                continue
            fkey = alert.finding_identity_key
            if fkey in finding_nodes:
                f_node = finding_nodes[fkey]
            else:
                status = "scanner_reported"
                if tool_id == "nikto_scan" and (alert.attributes or {}).get("noise_likely"):
                    status = "insufficient_evidence"
                hypothesis = alert.title
                if alert.plugin_or_template == "http-missing-security-headers" and alert.matcher_name:
                    hypothesis = f"Missing HTTP security header: {alert.matcher_name}"
                f_node = stable_id("cfind", fkey)
                finding_nodes[fkey] = f_node
                g.upsert_node(
                    GraphNode(
                        node_id=f_node,
                        node_type=NodeType.CandidateFinding,
                        attributes={
                            "finding_key": fkey,
                            "title": alert.title if not alert.matcher_name else (
                                f"{alert.title} [{alert.matcher_name}]" if alert.plugin_or_template == "http-missing-security-headers" else alert.title
                            ),
                            "severity": alert.severity,
                            "confidence": float(alert.confidence) if isinstance(alert.confidence, (int, float)) else None,
                            "verification_status": status,
                            "identity_basis": alert.identity_basis,
                            "underlying_hypothesis": hypothesis,
                            "source_scanners": [tool_id],
                            "merge_justification": "Canonical alert for identity key; exact duplicates retained as ScannerAlert with DUPLICATE_OF.",
                        },
                        provenance=ProvenanceBlock(
                            source_execution_id=exec_node,
                            artifact_ref=artifact_ref,
                            artifact_sha256=sha,
                            observation_id=obs_id,
                            evidence_span=f"line:{alert.line_index}",
                            evidence_fingerprint=alert.line_fingerprint,
                            normalization_version=NORMALIZATION_VERSION,
                            graph_created_at=created,
                        ),
                    )
                )
                ep = _endpoint_for(g, alert.affected_url, root_ep, created, asset_id)
                g.add_edge(RelType.OBSERVED_ON, f_node, ep if ep != asset_id else asset_id)
                g.add_edge(RelType.DERIVED_FROM, f_node, exec_node)
                g.add_edge(RelType.DERIVED_FROM, f_node, art_node)
                if obs_id:
                    g.add_edge(RelType.DERIVED_FROM, f_node, stable_id("obs", obs_id))

            a_node = alert_nodes[alert.alert_key]
            g.add_edge(
                RelType.SUPPORTED_BY,
                finding_nodes[fkey],
                a_node,
                attributes={"role": "primary_alert"},
                extra_key=a_node,
            )
            g.add_edge(
                RelType.SUPPORTED_BY,
                finding_nodes[fkey],
                art_node,
                attributes={"role": "raw_artifact"},
                extra_key=art_node,
            )

        # Link duplicate alerts to the same finding via primary
        for alert in alerts:
            if alert.alert_key not in canonical_alert:
                continue
            primary_key = canonical_alert[alert.alert_key]
            # find finding via primary alert
            primary_alert = next(a for a in alerts if a.alert_key == primary_key)
            fkey = primary_alert.finding_identity_key
            if fkey not in finding_nodes:
                continue
            g.add_edge(
                RelType.SUPPORTED_BY,
                finding_nodes[fkey],
                alert_nodes[alert.alert_key],
                attributes={"role": "duplicate_alert_instance"},
                extra_key=alert.alert_key,
            )

    # Cross-scanner RELATED_TO when same endpoint + overlapping theme (headers/cookie)
    _cross_relate(g)

    # Human review from post-audit queue (no invented GT)
    hr_path = post_audit_dir / "human_review_queue.json"
    if hr_path.is_file():
        hq = json.loads(hr_path.read_text(encoding="utf-8"))
        for item in hq.get("items") or []:
            case_id = item.get("case_id") or stable_id("hrcase", json.dumps(item, sort_keys=True)[:80])
            hr_node = stable_id("hr", case_id)
            g.upsert_node(
                GraphNode(
                    node_id=hr_node,
                    node_type=NodeType.HumanReview,
                    attributes={
                        "case_id": case_id,
                        "status": "pending_human_review",
                        "pending_human_review": True,
                        "human_confirmed": False,
                        "false_positive": None,
                        "scanner_reported_finding": item.get("scanner_reported_finding"),
                        "source_status": item.get("status"),
                    },
                    provenance=ProvenanceBlock(
                        artifact_ref=item.get("artifact_ref"),
                        observation_id=item.get("observation_id"),
                        graph_created_at=created,
                        notes=["imported_from_task_7_4_post_audit; no ground truth invented"],
                    ),
                )
            )
            # Best-effort link to findings by artifact + title overlap
            art_ref = item.get("artifact_ref")
            for f in g.nodes_of(NodeType.CandidateFinding):
                if art_ref and f.provenance.artifact_ref == art_ref:
                    title = (f.attributes.get("title") or "").lower()
                    reported = str(item.get("scanner_reported_finding") or "").lower()
                    if reported and (reported[:40] in title or title[:40] in reported or _loose_match(title, reported)):
                        g.add_edge(
                            RelType.REVIEWED_AS,
                            f.node_id,
                            hr_node,
                            attributes={"case_id": case_id, "pending": True},
                            extra_key=case_id,
                        )

    analysis = {
        "real_tool_executions": len(real_records),
        "nuclei": nuclei_meta,
        "merge_decisions": merge_log,
        "merge_decision_count": len(merge_log),
        "candidate_findings": len(g.nodes_of(NodeType.CandidateFinding)),
        "scanner_alerts": len(g.nodes_of(NodeType.ScannerAlert)),
        "integrity_errors": g.validate_integrity(),
    }
    g.meta["analysis"] = {
        "nuclei": nuclei_meta,
        "candidate_findings": analysis["candidate_findings"],
        "scanner_alerts": analysis["scanner_alerts"],
    }
    return g, analysis


def _loose_match(a: str, b: str) -> bool:
    tokens = [t for t in b.replace(":", " ").replace("-", " ").split() if len(t) > 4]
    return any(t in a for t in tokens[:3])


def _cross_relate(g: EvidenceGraph) -> None:
    """Evidence-aware RELATED_TO: shared endpoint + shared theme keywords across scanners."""
    findings = g.nodes_of(NodeType.CandidateFinding)
    # Index by observed endpoint
    by_ep: dict[str, list[GraphNode]] = {}
    for f in findings:
        for e in g.out_edges(f.node_id, RelType.OBSERVED_ON):
            by_ep.setdefault(e.dst_id, []).append(f)

    themes = {
        "missing_header": ("header", "csp", "x-content", "x-frame", "hsts", "strict-transport", "referrer-policy"),
        "cookie_flags": ("cookie", "httponly", "secure", "samesite"),
        "sri": ("sri", "subresource", "integrity"),
    }

    for ep, group in by_ep.items():
        if len(group) < 2:
            continue
        for i, a in enumerate(group):
            for b in group[i + 1 :]:
                sa = set(a.attributes.get("source_scanners") or [])
                sb = set(b.attributes.get("source_scanners") or [])
                if sa & sb:
                    continue  # same scanner handled elsewhere
                ta = (a.attributes.get("title") or "").lower() + " " + (a.attributes.get("underlying_hypothesis") or "").lower()
                tb = (b.attributes.get("title") or "").lower() + " " + (b.attributes.get("underlying_hypothesis") or "").lower()
                shared_theme = None
                for theme, kws in themes.items():
                    if any(k in ta for k in kws) and any(k in tb for k in kws):
                        shared_theme = theme
                        break
                if not shared_theme:
                    continue
                g.add_edge(
                    RelType.RELATED_TO,
                    a.node_id,
                    b.node_id,
                    attributes={
                        "justification": (
                            f"Cross-scanner related on shared endpoint with theme '{shared_theme}'. "
                            "Not merged; not confirmation."
                        ),
                        "theme": shared_theme,
                        "endpoint_node": ep,
                    },
                    extra_key=f"{shared_theme}:{ep}",
                )
