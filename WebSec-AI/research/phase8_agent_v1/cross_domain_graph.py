"""Phase 8.27 — Cross-Domain Evidence Graph (network/web/host/cloud)."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from research.autonomous_execution_v1.events import utc_now
from research.phase8_agent_v1.canonical_registry import DOMAIN_MAP


def build_cross_domain_graph(verification: dict[str, Any]) -> dict[str, Any]:
    findings = list(verification.get("findings") or [])
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []

    domain_nodes: dict[str, str] = {}
    for domain in ("network", "web", "host", "cloud", "research"):
        nid = f"dom_{domain}"
        domain_nodes[domain] = nid
        nodes.append({"node_id": nid, "kind": "domain", "label": domain})

    finding_nodes: dict[str, str] = {}
    for f in findings:
        nid = f"fnode_{f['finding_id']}"
        finding_nodes[f["finding_id"]] = nid
        domain = DOMAIN_MAP.get(str(f.get("tool_id")), "research")
        nodes.append(
            {
                "node_id": nid,
                "kind": "finding",
                "finding_id": f["finding_id"],
                "tool_id": f.get("tool_id"),
                "domain": domain,
                "verification_status": f.get("verification_status"),
                "target": f.get("target"),
            }
        )
        edges.append(
            {
                "edge_id": f"e_{uuid4().hex[:8]}",
                "source": domain_nodes[domain],
                "target": nid,
                "relation": "contains",
            }
        )

    # Correlate network open ports → web findings on same host/target family
    network = [f for f in findings if DOMAIN_MAP.get(str(f.get("tool_id"))) == "network"]
    web = [f for f in findings if DOMAIN_MAP.get(str(f.get("tool_id"))) == "web"]
    host = [f for f in findings if DOMAIN_MAP.get(str(f.get("tool_id"))) == "host"]
    cloud = [f for f in findings if DOMAIN_MAP.get(str(f.get("tool_id"))) == "cloud"]

    correlations = []
    for n in network:
        for w in web:
            edges.append(
                {
                    "edge_id": f"e_{uuid4().hex[:8]}",
                    "source": finding_nodes[n["finding_id"]],
                    "target": finding_nodes[w["finding_id"]],
                    "relation": "may_enable",
                    "note": "network_service_to_web_finding",
                }
            )
            correlations.append(
                {
                    "from": n["finding_id"],
                    "to": w["finding_id"],
                    "relation": "network_to_web",
                    "evidence_linked": bool(
                        n.get("raw_evidence_reference") and w.get("raw_evidence_reference")
                    ),
                }
            )
    for w in web:
        for h in host:
            edges.append(
                {
                    "edge_id": f"e_{uuid4().hex[:8]}",
                    "source": finding_nodes[w["finding_id"]],
                    "target": finding_nodes[h["finding_id"]],
                    "relation": "contextualizes",
                    "note": "web_to_host_config",
                }
            )
            correlations.append(
                {
                    "from": w["finding_id"],
                    "to": h["finding_id"],
                    "relation": "web_to_host",
                    "evidence_linked": bool(
                        w.get("raw_evidence_reference") and h.get("raw_evidence_reference")
                    ),
                }
            )

    return {
        "schema_version": "websec_phase8_27_cross_domain_graph_v1.0.0",
        "created_at": utc_now(),
        "n_nodes": len(nodes),
        "n_edges": len(edges),
        "n_correlations": len(correlations),
        "domain_counts": {
            "network": len(network),
            "web": len(web),
            "host": len(host),
            "cloud": len(cloud),
        },
        "nodes": nodes,
        "edges": edges,
        "correlations": correlations,
        "note": "Correlation expresses possible linkage; not automatic CVE confirmation.",
    }
