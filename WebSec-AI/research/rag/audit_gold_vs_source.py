#!/usr/bin/env python3
"""Audit held-out/SFT gold strings against retrieved authoritative sources.

Does NOT modify training datasets. Writes mismatch reports for eval/source-only scoring.
"""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from research.rag.retrieve import CVE_RE, CWE_RE, TECH_RE, BENCH_RE, CyberRetriever, extract_query_ids
from research.rag.verify import verify_completion

ROOT = Path(__file__).resolve().parents[2]
HELDOUT = ROOT / "datasets" / "retrieval" / "eval_v1" / "heldout_case_ids.json"
OUT = ROOT / "datasets" / "reports" / "rag_v1" / "gold_vs_source_audit.json"
OUT_MD = ROOT / "datasets" / "reports" / "rag_v1" / "gold_vs_source_audit.md"
INDEX = ROOT / "datasets" / "retrieval" / "cyber_kb_v1"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_jsonl(path: Path) -> list[dict]:
    rows = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def load_heldout_rows(ids: list[str]) -> list[dict[str, Any]]:
    wanted = set(ids)
    found: dict[str, dict] = {}
    for path in (
        ROOT / "datasets" / "testing" / "test.jsonl",
        ROOT / "datasets" / "expansions" / "sft_general_v1" / "splits" / "test.jsonl",
    ):
        if not path.exists():
            continue
        for row in load_jsonl(path):
            eid = row.get("example_id")
            if eid in wanted and eid not in found:
                found[eid] = row
    return [found[i] for i in ids if i in found]


def gold_of(row: dict) -> str:
    return next((m.get("content") or "" for m in row.get("messages") or [] if m.get("role") == "assistant"), "")


def user_of(row: dict) -> str:
    return next((m.get("content") or "" for m in row.get("messages") or [] if m.get("role") == "user"), "")


def source_authority_fields(docs: list[dict[str, Any]]) -> dict[str, Any]:
    fields: dict[str, Any] = {"cve_cwe": {}, "owasp": {}, "techniques": {}, "unsw": {}}
    for doc in docs:
        labels = doc.get("labels") or {}
        src = doc.get("source")
        if src == "nvd_cve" and labels.get("cve_id"):
            fields["cve_cwe"][labels["cve_id"]] = sorted(labels.get("cwe_ids") or [])
        elif src == "owasp_benchmark" and labels.get("test_name"):
            fields["owasp"][labels["test_name"]] = {
                "category": labels.get("category"),
                "cwe_ids": labels.get("cwe_ids"),
                "is_vulnerable": labels.get("is_vulnerable"),
            }
        elif src == "mitre_attack":
            for tid in labels.get("technique_ids") or []:
                fields["techniques"][str(tid).upper()] = labels.get("name")
        elif src == "unsw_nb15":
            fields["unsw"][str(labels.get("row_id"))] = {
                "attack_cat": labels.get("attack_cat"),
                "label": labels.get("label"),
                "official_split": labels.get("official_split"),
            }
    return fields


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--index", default=str(INDEX))
    parser.add_argument("--heldout", default=str(HELDOUT))
    parser.add_argument("--out", default=str(OUT))
    args = parser.parse_args()

    meta = json.loads(Path(args.heldout).read_text(encoding="utf-8"))
    rows = load_heldout_rows(meta["example_ids"])
    retriever = CyberRetriever(args.index)

    results = []
    for row in rows:
        user = user_of(row)
        gold = gold_of(row)
        docs = retriever.retrieve(user, top_k=5)
        # Prefer exact hits for authority
        exact = [d for d in docs if d.get("match") in {"exact_id", "unsw_id"}] or docs
        ver = verify_completion(gold, exact, query_ids=extract_query_ids(user))
        authority = source_authority_fields(exact)
        gold_cwes = sorted({m.group(0).upper() for m in CWE_RE.finditer(gold)})
        gold_cves = sorted({m.group(0).upper() for m in CVE_RE.finditer(gold)})
        mismatch = ver["overall"] in {"contradicted", "unsupported", "insufficient_evidence", "conflicting_evidence"}
        results.append(
            {
                "example_id": row.get("example_id"),
                "task_type": (row.get("metadata") or {}).get("task_type"),
                "gold_verification": ver["overall"],
                "mismatch_vs_source": mismatch,
                "gold_cves": gold_cves,
                "gold_cwes": gold_cwes,
                "source_authority": authority,
                "checks": ver.get("checks") or [],
                "recommendation": (
                    "Use source_authority for factuality scoring; do not treat gold as ground truth."
                    if mismatch
                    else "Gold consistent with retrieved source fields on checked claims."
                ),
            }
        )

    summary = {
        "generated_at_utc": utc_now(),
        "n_rows": len(results),
        "n_mismatch": sum(1 for r in results if r["mismatch_vs_source"]),
        "n_consistent": sum(1 for r in results if not r["mismatch_vs_source"]),
        "by_overall": {},
        "training_data_modified": False,
        "policy": "Audit only — training/gold files remain immutable; eval must be source-only.",
    }
    for r in results:
        summary["by_overall"][r["gold_verification"]] = summary["by_overall"].get(r["gold_verification"], 0) + 1

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = {"summary": summary, "results": results}
    out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    lines = [
        "# Gold vs Source Audit",
        "",
        f"- Generated: `{summary['generated_at_utc']}`",
        f"- Rows: **{summary['n_rows']}**",
        f"- Mismatch vs source: **{summary['n_mismatch']}**",
        f"- Consistent: **{summary['n_consistent']}**",
        f"- Training data modified: `{summary['training_data_modified']}`",
        "",
        "| example_id | task_type | gold_verification | mismatch |",
        "|---|---|---|:---:|",
    ]
    for r in results:
        lines.append(
            f"| {r['example_id']} | {r['task_type']} | {r['gold_verification']} | {r['mismatch_vs_source']} |"
        )
    lines.append("")
    Path(str(out).replace(".json", ".md")).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
