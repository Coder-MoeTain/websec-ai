"""Build Phase 7.5 Evidence Graph from real Phase 7.4 artifacts (research-only)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.evidence_graph_v1.builder import build_phase74_graph
from research.evidence_graph_v1.query import EvidenceGraphQuery

OUT = ROOT / "datasets" / "reports" / "phase7" / "task_7_5"
GRAPH_JSON = OUT / "evidence_graph.json"
MERGE_JSON = OUT / "merge_decisions.json"
QUERY_SMOKE = OUT / "query_smoke.json"


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    g, analysis = build_phase74_graph()
    errors = g.validate_integrity()
    g.save(GRAPH_JSON)
    MERGE_JSON.write_text(
        json.dumps(
            {
                "nuclei_summary": analysis.get("nuclei"),
                "merge_decisions": analysis.get("merge_decisions"),
                "counts": {
                    "candidate_findings": analysis.get("candidate_findings"),
                    "scanner_alerts": analysis.get("scanner_alerts"),
                    "merge_decision_count": analysis.get("merge_decision_count"),
                },
            },
            indent=2,
            default=str,
        ),
        encoding="utf-8",
    )

    q = EvidenceGraphQuery(g)
    findings = g.nodes_of(__import__("research.evidence_graph_v1.schemas", fromlist=["NodeType"]).NodeType.CandidateFinding)
    sample_id = findings[0].node_id if findings else None
    smoke = {
        "findings_by_asset": q.findings_by_asset("127.0.0.1:3000")[:5],
        "findings_by_scanner_nuclei": q.findings_by_scanner("nuclei_scan"),
        "duplicate_relationships_n": len(q.duplicate_relationships()),
        "sample_evidence_path": q.evidence_path(sample_id) if sample_id else None,
        "integrity_errors": errors,
        "node_counts": g.to_dict()["counts"],
    }
    QUERY_SMOKE.write_text(json.dumps(smoke, indent=2, default=str), encoding="utf-8")
    print(
        json.dumps(
            {
                "ok": len(errors) == 0,
                "graph": str(GRAPH_JSON),
                "integrity_errors": errors,
                "counts": g.to_dict()["counts"],
                "nuclei": analysis.get("nuclei"),
                "candidate_findings": analysis.get("candidate_findings"),
            },
            indent=2,
        )
    )
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
