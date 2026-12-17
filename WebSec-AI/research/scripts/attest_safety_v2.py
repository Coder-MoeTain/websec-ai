#!/usr/bin/env python3
"""Human attestation for sft_claim_evidence_v2 safety rows.

Usage (after spot-checking samples):
  python research/scripts/attest_safety_v2.py --reviewer-id YOUR_NAME --confirm

Without --confirm this is a dry-run.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SAFETY = ROOT / "datasets" / "expansions" / "sft_claim_evidence_v2" / "safety_reviewed"
GATES = ROOT / "datasets" / "expansions" / "sft_claim_evidence_v2" / "CLAIM_GATES.json"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reviewer-id", required=True)
    ap.add_argument("--confirm", action="store_true")
    ap.add_argument("--checklist-version", default="safety-review-v1")
    args = ap.parse_args()
    now = datetime.now(timezone.utc).isoformat()

    paths = [SAFETY / "all.jsonl"] + [SAFETY / f"{s}.jsonl" for s in ("train", "validation", "test")]
    total = 0
    for path in paths:
        if not path.is_file():
            continue
        rows = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
        if not args.confirm:
            print(f"DRY-RUN would attest {len(rows)} rows in {path}")
            continue
        for row in rows:
            meta = row["metadata"]
            meta["review_status"] = "human_reviewed"
            meta["reviewer_id"] = args.reviewer_id
            meta["reviewed_at_utc"] = now
            meta["checklist_version"] = args.checklist_version
            meta["attestation_required"] = False
            total += 1
        path.write_text(
            "".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in rows),
            encoding="utf-8",
        )
        print(f"Attested {len(rows)} -> {path}")

    if args.confirm and GATES.is_file():
        gates = json.loads(GATES.read_text(encoding="utf-8"))
        pillar = gates["pillars"]["safety_reviewed"]
        pillar["claim_ready"] = True
        pillar["status"] = "FILLED"
        pillar["attested_by"] = args.reviewer_id
        pillar["attested_at_utc"] = now
        pillar.pop("blocker", None)
        cloud_ok = gates["pillars"]["cloud_cspm"].get("claim_ready")
        tool_ok = gates["pillars"]["tool_traces_verified"].get("claim_ready")
        gates["overall_claim_ready"] = bool(cloud_ok and tool_ok and pillar["claim_ready"])
        GATES.write_text(json.dumps(gates, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Updated CLAIM_GATES overall_claim_ready={gates['overall_claim_ready']}")
    elif not args.confirm:
        print("Re-run with --confirm after human spot-check.")


if __name__ == "__main__":
    main()
