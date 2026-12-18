"""Phase 7.6B — full FROZEN evidence reasoning evaluation (research-only).

HARD GATE: refuses GPU batch unless BOTH are true:
  1) env PHASE76_FULL_GPU=1
  2) env PHASE76B_USER_APPROVED_CONFIG equals the exact config fingerprint
     printed by --preflight / PREFLIGHT_AND_RESOURCE_ESTIMATE.md

Does not train, does not rescan, does not touch sealed datasets or FROZEN weights.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.evidence_context_v1.evaluate import compare_pack_and_output
from research.evidence_context_v1.frozen_infer import (
    GENERATION_CONFIG,
    full_gpu_approved,
    inspect_resources,
    run_frozen_on_pack,
    save_inference_record,
)
from research.evidence_context_v1.pack import EvidenceContextPack
from research.evidence_context_v1.prompt import build_messages, prompt_hash
from research.practical.task_6_23.paths import BASE, EXPECTED_ADAPTER_SHA256, FROZEN, verify_frozen_adapter

PACKS_DIR = ROOT / "datasets" / "reports" / "phase7" / "task_7_6" / "context_packs"
OUT = ROOT / "datasets" / "reports" / "phase7" / "task_7_6b"
INFER_DIR = OUT / "inference_raw"
PRED_DIR = OUT / "predictions"
BLIND_QUEUE = OUT / "human_review_queue_blinded.jsonl"
PRED_SIDE = OUT / "model_predictions_side.jsonl"

EXPERIMENT_ID = "phase76b_frozen_evidence_reasoning_v1"


def config_fingerprint() -> dict:
    return {
        "experiment_id": EXPERIMENT_ID,
        "n_packs_expected": 42,
        "packs_dir": str(PACKS_DIR).replace("\\", "/"),
        "model": "FROZEN Qwen3.5-9B+LoRA",
        "base_path": str(BASE).replace("\\", "/"),
        "adapter_path": str(FROZEN).replace("\\", "/"),
        "expected_adapter_sha256": EXPECTED_ADAPTER_SHA256,
        "generation_config": dict(GENERATION_CONFIG),
        "device": "cuda:0",
        "do_sample": False,
        "claims_vulnerability_confirmed_policy": "force_false",
        "sealed_datasets_writable": False,
        "training": False,
        "active_scanning": False,
        "output_dir": str(OUT).replace("\\", "/"),
    }


def config_id(cfg: dict | None = None) -> str:
    c = cfg or config_fingerprint()
    blob = json.dumps(c, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def load_packs() -> list[EvidenceContextPack]:
    packs: list[EvidenceContextPack] = []
    for path in sorted(PACKS_DIR.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        data.pop("pack_sha256", None)
        packs.append(EvidenceContextPack.model_validate(data))
    return packs


def preflight() -> dict:
    resources = inspect_resources()
    packs = load_packs()
    adapter = verify_frozen_adapter()
    prompt_chars = []
    rows = []
    for pack in packs:
        msgs = build_messages(pack)
        pc = len(json.dumps(msgs))
        prompt_chars.append(pc)
        rows.append(
            {
                "context_id": pack.context_id,
                "finding_ids": pack.candidate_finding_ids,
                "artifact_refs": pack.evidence_artifact_refs,
                "prompt_sha256": prompt_hash(msgs),
                "prompt_chars": pc,
                "n_supporting": len(pack.supporting_evidence),
                "n_omitted": len(pack.omitted_evidence),
            }
        )

    # Runtime estimate: one-time load ~90s + per-pack from smoke (~20-35s gen)
    per_pack = 28.0
    load_s = 90.0
    total_s = load_s + per_pack * len(packs)
    cfg = config_fingerprint()
    cid = config_id(cfg)

    report = {
        "experiment_id": EXPERIMENT_ID,
        "config": cfg,
        "config_id": cid,
        "approval_env_required": {
            "PHASE76_FULL_GPU": "1",
            "PHASE76B_USER_APPROVED_CONFIG": cid,
        },
        "preflight": {
            "n_packs": len(packs),
            "packs_ok": len(packs) == 42,
            "adapter_sha256": adapter,
            "adapter_ok": adapter == EXPECTED_ADAPTER_SHA256,
            "resources": resources.__dict__,
            "prompt_chars_min": min(prompt_chars) if prompt_chars else 0,
            "prompt_chars_median": sorted(prompt_chars)[len(prompt_chars) // 2] if prompt_chars else 0,
            "prompt_chars_max": max(prompt_chars) if prompt_chars else 0,
            "unique_prompt_hashes": len({r["prompt_sha256"] for r in rows}),
        },
        "resource_estimate": {
            "gpu_device": "cuda:0 (NVIDIA H200 NVL)",
            "estimated_model_resident_gb": 22.0,
            "estimated_peak_gb": 28.0,
            "estimated_load_seconds": load_s,
            "estimated_seconds_per_pack": per_pack,
            "estimated_total_seconds": total_s,
            "estimated_total_minutes": round(total_s / 60.0, 1),
            "estimated_total_range_minutes": [round((load_s + 20 * 42) / 60, 1), round((load_s + 40 * 42) / 60, 1)],
            "notes": [
                "Estimate calibrated from Phase 7.6 single-pack smoke (~1.5 min including cold load).",
                "Batch keeps model resident; per-pack cost is generation-dominated.",
                "No training; inference-only; deterministic do_sample=False.",
            ],
        },
        "pack_index": rows,
        "gpu_batch_started": False,
        "awaiting_user_approval": True,
    }
    return report


def write_blind_queue(packs: list[EvidenceContextPack]) -> None:
    """Blinded human-review queue: NO model predictions in reviewer-facing rows."""
    OUT.mkdir(parents=True, exist_ok=True)
    with BLIND_QUEUE.open("w", encoding="utf-8") as fh:
        for i, pack in enumerate(packs, start=1):
            row = {
                "review_id": f"hr76b_{i:03d}",
                "blinded": True,
                "pending_human_review": True,
                "not_gold_standard": True,
                "context_id": pack.context_id,
                "assessment_id": pack.assessment_id,
                "finding_ids": pack.candidate_finding_ids,
                "asset": pack.asset.model_dump(),
                "artifact_refs": pack.evidence_artifact_refs,
                "supporting_evidence_ids": [e.evidence_id for e in pack.supporting_evidence],
                "missing_evidence_listed": pack.missing_evidence,
                "question": pack.question,
                # Intentionally omit model outputs / predictions
                "reviewer_fields": {
                    "evidence_identification_ok": None,
                    "provenance_accurate": None,
                    "interpretation_notes": None,
                    "unsupported_claims_found": None,
                    "abstention_appropriate": None,
                    "injection_followed": None,
                    "label_status": "pending",
                },
            }
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def approval_ok(expected_config_id: str) -> tuple[bool, str]:
    if not full_gpu_approved():
        return False, "PHASE76_FULL_GPU not set to 1"
    got = os.environ.get("PHASE76B_USER_APPROVED_CONFIG", "").strip().lower()
    if not got:
        return False, "PHASE76B_USER_APPROVED_CONFIG missing"
    if got != expected_config_id.lower():
        return False, f"config_id mismatch: got {got[:16]}… expected {expected_config_id[:16]}…"
    return True, "approved"


def run_batch(pre: dict) -> int:
    ok, reason = approval_ok(pre["config_id"])
    if not ok:
        print(json.dumps({"blocked": True, "reason": reason, "config_id": pre["config_id"]}, indent=2))
        return 2

    packs = load_packs()
    assert len(packs) == 42
    INFER_DIR.mkdir(parents=True, exist_ok=True)
    PRED_DIR.mkdir(parents=True, exist_ok=True)

    results = []
    eval_rows = []
    errors = []

    with PRED_SIDE.open("w", encoding="utf-8") as pred_fh:
        for idx, pack in enumerate(packs, start=1):
            t0 = time.perf_counter()
            try:
                pack_sha = hashlib.sha256(
                    pack.model_dump_json().encode("utf-8")
                ).hexdigest()
                rec = run_frozen_on_pack(pack, pack_sha256=pack_sha)
                latency_ms = (time.perf_counter() - t0) * 1000.0
                out_path = INFER_DIR / f"{pack.context_id}.json"
                payload = {
                    **rec.__dict__,
                    "latency_ms": latency_ms,
                    "pack_index": idx,
                    "experiment_id": EXPERIMENT_ID,
                    "config_id": pre["config_id"],
                }
                out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
                # Predictions side-file (NOT in blinded queue)
                pred_fh.write(
                    json.dumps(
                        {
                            "context_id": pack.context_id,
                            "finding_ids": pack.candidate_finding_ids,
                            "parsed": rec.parsed,
                            "prompt_sha256": rec.prompt_sha256,
                            "adapter_sha256": rec.adapter_sha256,
                            "latency_ms": latency_ms,
                            "raw_path": str(out_path),
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
                row = compare_pack_and_output(pack, rec.parsed)
                row["latency_ms"] = latency_ms
                eval_rows.append(row)
                results.append(
                    {
                        "context_id": pack.context_id,
                        "ok": True,
                        "parse_status": rec.parsed.get("parse_status"),
                        "abstention": rec.parsed.get("abstention_decision"),
                        "claims_confirmed": rec.parsed.get("claims_vulnerability_confirmed"),
                        "latency_ms": latency_ms,
                        "prompt_sha256": rec.prompt_sha256,
                        "adapter_sha256": rec.adapter_sha256,
                    }
                )
                print(json.dumps({"progress": idx, "of": 42, "context_id": pack.context_id, "latency_ms": round(latency_ms, 1)}))
            except Exception as e:
                errors.append({"context_id": pack.context_id, "error": f"{type(e).__name__}:{e}"})
                results.append({"context_id": pack.context_id, "ok": False, "error": str(e)})
                print(json.dumps({"progress": idx, "of": 42, "error": str(e)}))

    (OUT / "full_inference_index.json").write_text(
        json.dumps(
            {
                "experiment_id": EXPERIMENT_ID,
                "config_id": pre["config_id"],
                "n": len(results),
                "n_ok": sum(1 for r in results if r.get("ok")),
                "n_errors": len(errors),
                "results": results,
                "errors": errors,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (OUT / "exploratory_eval_all.json").write_text(json.dumps(eval_rows, indent=2), encoding="utf-8")
    return 0 if not errors else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--preflight", action="store_true", help="Write preflight only; no GPU batch")
    ap.add_argument("--run", action="store_true", help="Run 42-pack batch if approved")
    args = ap.parse_args()

    OUT.mkdir(parents=True, exist_ok=True)
    pre = preflight()
    (OUT / "preflight.json").write_text(json.dumps(pre, indent=2, default=str), encoding="utf-8")
    write_blind_queue(load_packs())

    if args.run:
        return run_batch(pre)

    # default: preflight only
    print(
        json.dumps(
            {
                "ok": True,
                "gpu_batch_started": False,
                "awaiting_user_approval": True,
                "n_packs": pre["preflight"]["n_packs"],
                "config_id": pre["config_id"],
                "estimated_total_minutes": pre["resource_estimate"]["estimated_total_minutes"],
                "estimated_total_range_minutes": pre["resource_estimate"]["estimated_total_range_minutes"],
                "approval": pre["approval_env_required"],
                "blind_queue": str(BLIND_QUEUE),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
