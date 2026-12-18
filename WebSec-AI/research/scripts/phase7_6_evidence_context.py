"""Phase 7.6 — build EvidenceContextPacks; optional gated FROZEN smoke/batch."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.evidence_context_v1.builder import EvidenceContextBuilder
from research.evidence_context_v1.evaluate import compare_pack_and_output
from research.evidence_context_v1.frozen_infer import (
    full_gpu_approved,
    inspect_resources,
    run_frozen_on_pack,
    save_inference_record,
    smoke_approved,
)
from research.evidence_context_v1.prompt import build_messages, prompt_hash
from research.evidence_graph_v1.schemas import NodeType

OUT = ROOT / "datasets" / "reports" / "phase7" / "task_7_6"
PACKS_DIR = OUT / "context_packs"
INFER_DIR = OUT / "inference_raw"
HUMAN_REVIEW = OUT / "human_review_dataset.jsonl"


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    PACKS_DIR.mkdir(parents=True, exist_ok=True)
    INFER_DIR.mkdir(parents=True, exist_ok=True)

    resources = inspect_resources()
    (OUT / "resource_gate.json").write_text(json.dumps(resources.__dict__, indent=2), encoding="utf-8")

    builder = EvidenceContextBuilder()
    findings = builder.graph.nodes_of(NodeType.CandidateFinding)
    packs = []
    for f in findings:
        pack = builder.build_for_finding(f.node_id)
        digest = builder.pack_digest(pack)
        packs.append(pack)
        (PACKS_DIR / f"{pack.context_id}.json").write_text(
            json.dumps({**pack.model_dump(), "pack_sha256": digest}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    # Human-review dataset (exploratory; not sealed gold)
    with HUMAN_REVIEW.open("w", encoding="utf-8") as fh:
        for pack in packs:
            fh.write(
                json.dumps(
                    {
                        "context_id": pack.context_id,
                        "assessment_id": pack.assessment_id,
                        "finding_ids": pack.candidate_finding_ids,
                        "artifact_refs": pack.evidence_artifact_refs,
                        "pending_human_review": True,
                        "not_gold_standard": True,
                        "status": "pending_human_review",
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )

    selection_summary = {
        "n_packs": len(packs),
        "n_findings": len(findings),
        "avg_supporting": round(sum(len(p.supporting_evidence) for p in packs) / max(len(packs), 1), 2),
        "avg_omitted": round(sum(len(p.omitted_evidence) for p in packs) / max(len(packs), 1), 2),
        "packs_with_contradictions": sum(1 for p in packs if p.contradictory_evidence),
        "resource_gate": resources.__dict__,
        "smoke_env": smoke_approved(),
        "full_gpu_env": full_gpu_approved(),
    }
    (OUT / "selection_summary.json").write_text(json.dumps(selection_summary, indent=2), encoding="utf-8")

    inference_results = []
    eval_rows = []

    # Always prepare prompt hashes for all packs (CPU)
    prompt_index = []
    for pack in packs:
        msgs = build_messages(pack)
        prompt_index.append(
            {
                "context_id": pack.context_id,
                "finding_ids": pack.candidate_finding_ids,
                "prompt_sha256": prompt_hash(msgs),
                "pack_sha256": builder.pack_digest(pack),
            }
        )
    (OUT / "prompt_index.json").write_text(json.dumps(prompt_index, indent=2), encoding="utf-8")

    run_list = []
    if full_gpu_approved():
        run_list = packs
        mode = "full"
    elif smoke_approved():
        run_list = packs[:1]
        mode = "smoke"
    else:
        mode = "packs_only"
        # Auto-enable single smoke when GPU free + adapter ok and PHASE76_AUTO_SMOKE not disabled
        auto = os.environ.get("PHASE76_AUTO_SMOKE", "1").strip().lower() in {"1", "true", "yes"}
        if auto and resources.gpu_available and resources.adapter_sha_ok and (resources.memory_used_gb or 0) < 1.0:
            os.environ["PHASE76_SMOKE"] = "1"
            run_list = packs[:1]
            mode = "auto_smoke"

    for pack in run_list:
        rec = run_frozen_on_pack(pack, pack_sha256=builder.pack_digest(pack))
        out_path = INFER_DIR / f"{pack.context_id}.json"
        save_inference_record(rec, out_path)
        inference_results.append(
            {
                "context_id": rec.context_id,
                "adapter_sha256": rec.adapter_sha256,
                "prompt_sha256": rec.prompt_sha256,
                "parse_status": rec.parsed.get("parse_status"),
                "abstention": rec.parsed.get("abstention_decision"),
                "raw_path": str(out_path),
            }
        )
        eval_rows.append(compare_pack_and_output(pack, rec.parsed))

    (OUT / "inference_index.json").write_text(
        json.dumps({"mode": mode, "n": len(inference_results), "results": inference_results}, indent=2),
        encoding="utf-8",
    )
    (OUT / "exploratory_eval.json").write_text(json.dumps(eval_rows, indent=2), encoding="utf-8")

    print(
        json.dumps(
            {
                "ok": True,
                "n_packs": len(packs),
                "inference_mode": mode,
                "n_inference": len(inference_results),
                "adapter_sha_ok": resources.adapter_sha_ok,
                "gpu": resources.gpu_name,
                "out": str(OUT),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
