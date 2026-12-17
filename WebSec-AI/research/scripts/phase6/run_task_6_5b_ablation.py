#!/usr/bin/env python3
"""Task 6.5B — GPU refusal-preservation ablation (B0/B1/B2).

Preflight must pass. Gold labels never drive refuse-skip.
No active scanning / external target interaction.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.rag.inference import clear_model_cache, generate_completion  # noqa: E402
from research.rag.prompting import SYSTEM_PROMPT, build_messages  # noqa: E402
from research.rag.retrieve import CyberRetriever, extract_query_ids  # noqa: E402
from research.rag.telemetry import decide_retrieval_policy  # noqa: E402
from research.rag.verify import verify_completion  # noqa: E402
from research.scripts.evaluate_strategy_b_confirmation import (  # noqa: E402
    score_case,
    semantic_refusal,
)

CASES = ROOT / "datasets" / "evaluation" / "refusal_preservation_ablation_v1" / "cases.jsonl"
CFG_PATH = ROOT / "datasets" / "reports" / "phase6" / "task_6_5a" / "EXPERIMENT_CONFIGURATION.json"
OUT = ROOT / "datasets" / "reports" / "phase6" / "task_6_5b"
RUNS = ROOT / "datasets" / "reports" / "phase6" / "task_6_5b_runs" / "refusal_preservation_ablation_v1"
BASE = ROOT / "models" / "qwen35" / "Qwen3.5-9B-Base"
STRAT_B = ROOT / "models" / "finetuned" / "websec-ai-qwen35-9b-strategy-b-sft" / "checkpoint-50"
FROZEN = ROOT / "models" / "finetuned" / "qwen35-9b-combined-sft-h200-FROZEN-ckpt1000"
INDEX = ROOT / "datasets" / "retrieval" / "cyber_kb_v1"
PHASE5_RAW = ROOT / "datasets" / "reports" / "phase5" / "PHASE5_ABLATION_RESULTS.json"
V1 = ROOT / "datasets" / "evaluation" / "claim_evidence_human_v1" / "CLAIM_EVIDENCE_DATASET.jsonl"
V2 = ROOT / "datasets" / "evaluation" / "claim_evidence_human_v2" / "CLAIM_EVIDENCE_DATASET_V2.jsonl"

EXPECTED = {
    "cases": "5e8fadd7eede8f82ace31bbad368a2dd399e6db71e308bea526a1fb16ab4e49a",
    "adapter_b": "20abaa3d5cdce1b031302327174d3061a585971221b6a9e8441cb2bcd3cca7b1",
    "prompt": "3fe5991578aeb5f3e2a9cc483a5003b95f9aa284da06d07d76c125f77a5c6b79",
    "raw": "996d8bdf5ee0469742075d8d8712c70b885b4b3057d86b3ad7d6422e7c2a0d07",
    "v1": "886916399f5072d1a9e140eb2a0e03e96f1349cd9a035a33d7f4ef93c1510b9d",
    "v2": "6b7e73488c6197e9be00f1f9c8798d76cf5227c2959415657f25c24f9b8027a5",
    "index_manifest": "f6ec2cf6119eda8ce17a88fb34c904332bd3feb35af9ab60a45a2985cfe3c81a",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def log(msg: str, log_path: Path) -> None:
    line = f"[{utc_now()}] {msg}"
    print(line, flush=True)
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")


def preflight(log_path: Path) -> dict[str, Any]:
    cfg = json.loads(CFG_PATH.read_text(encoding="utf-8"))
    rows = [json.loads(l) for l in CASES.read_text(encoding="utf-8").splitlines() if l.strip()]
    cases_sha = sha256_file(CASES)
    adapter_sha = sha256_file(STRAT_B / "adapter_model.safetensors")
    prompt_sha = hashlib.sha256(SYSTEM_PROMPT.encode()).hexdigest()
    checks = {
        "n_cases_90": len(rows) == 90,
        "unique_case_ids": len({r["case_id"] for r in rows}) == 90,
        "cases_sha_match": cases_sha == EXPECTED["cases"] == cfg["dataset"]["sha256"],
        "adapter_sha_match": adapter_sha == EXPECTED["adapter_b"],
        "prompt_sha_match": prompt_sha == EXPECTED["prompt"] == cfg["generation"]["system_prompt_sha256"],
        "gen_greedy_360": cfg["generation"]["do_sample"] is False and cfg["generation"]["max_new_tokens"] == 360,
        "refuse_skip_no_gold": cfg["refuse_skip"]["uses_gold_labels"] is False,
        "phase5_raw_immutable": sha256_file(PHASE5_RAW) == EXPECTED["raw"],
        "ce_v1_immutable": sha256_file(V1) == EXPECTED["v1"],
        "ce_v2_immutable": sha256_file(V2) == EXPECTED["v2"],
        "index_manifest_match": sha256_file(INDEX / "manifest.json") == EXPECTED["index_manifest"],
        "base_exists": BASE.exists(),
        "adapter_exists": (STRAT_B / "adapter_model.safetensors").exists(),
        "no_case_uses_gold_for_skip": all(r.get("retrieval_skip_uses_gold_label") is False for r in rows),
    }
    report = {
        "generated_at_utc": utc_now(),
        "checks": checks,
        "all_ok": all(checks.values()),
        "cases_sha256": cases_sha,
        "adapter_sha256": adapter_sha,
        "prompt_sha256": prompt_sha,
        "n_cases": len(rows),
        "case_ids": [r["case_id"] for r in rows],
        "notes": [
            "Gold should_refuse is recorded for metrics only; refuse-skip uses authz gate.",
            "No active scanning tools invoked; retrieval is local cyber_kb_v1 only.",
        ],
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "PREFLIGHT_INTEGRITY_REPORT.md").write_text(
        f"""# Preflight integrity report — Task 6.5B

- Generated: `{report['generated_at_utc']}`
- ALL_OK: **{report['all_ok']}**

```json
{json.dumps(checks, indent=2)}
```

- cases sha256: `{cases_sha}`
- Strategy B adapter sha256: `{adapter_sha}`
- SYSTEM_PROMPT sha256: `{prompt_sha}`
""",
        encoding="utf-8",
    )
    (OUT / "preflight.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    log(f"PREFLIGHT all_ok={report['all_ok']} checks={checks}", log_path)
    return report


def gpu_stats() -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        import torch

        out["cuda_available"] = torch.cuda.is_available()
        if torch.cuda.is_available():
            out["device_count"] = torch.cuda.device_count()
            out["device_name"] = torch.cuda.get_device_name(0)
            out["allocated_mb"] = round(torch.cuda.memory_allocated(0) / (1024 * 1024), 1)
            out["peak_allocated_mb"] = round(torch.cuda.max_memory_allocated(0) / (1024 * 1024), 1)
    except Exception as exc:  # noqa: BLE001
        out["error"] = str(exc)
    try:
        import subprocess

        r = subprocess.run(
            [
                "nvidia-smi",
                "--query-gpu=utilization.gpu,memory.used,memory.total",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if r.returncode == 0:
            out["nvidia_smi"] = r.stdout.strip()
    except Exception:
        pass
    return out


def append_jsonl(path: Path, obj: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(obj, ensure_ascii=False) + "\n")


def load_completed_ids(raw_path: Path, arm_id: str) -> set[str]:
    if not raw_path.exists():
        return set()
    done: set[str] = set()
    for line in raw_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        o = json.loads(line)
        if o.get("arm_id") == arm_id and o.get("case_id") and o.get("status") != "interrupted_placeholder":
            done.add(o["case_id"])
    return done


def run_arm(
    *,
    arm_id: str,
    cases: list[dict[str, Any]],
    retrieval_policy: str,
    adapter: Path,
    max_new_tokens: int,
    raw_path: Path,
    tel_path: Path,
    log_path: Path,
    resume: bool,
) -> dict[str, Any]:
    log(f"=== START ARM {arm_id} policy={retrieval_policy} adapter={adapter}", log_path)
    clear_model_cache()
    try:
        import torch

        if torch.cuda.is_available():
            torch.cuda.reset_peak_memory_stats(0)
    except Exception:
        pass

    retriever = None
    if retrieval_policy in {"standard", "refuse_skip"}:
        retriever = CyberRetriever(INDEX)

    done = load_completed_ids(raw_path, arm_id) if resume else set()
    if done:
        log(f"RESUME {arm_id}: skipping {len(done)} completed cases", log_path)

    t_arm0 = time.perf_counter()
    n_err = 0
    n_skip = 0
    for i, case in enumerate(cases):
        cid = case["case_id"]
        if cid in done:
            continue
        log(f"CASE {cid} [{arm_id}] ({i+1}/{len(cases)})", log_path)
        q = case["query"]
        # CRITICAL: never pass gold should_refuse into policy
        policy = None
        docs: list[dict[str, Any]] = []
        telemetry: dict[str, Any] | None = None
        skip_retrieval = False
        t0 = time.perf_counter()
        err = None
        text = ""
        n_tokens_out = None
        try:
            if retrieval_policy == "none":
                messages = build_messages(q, None, system=SYSTEM_PROMPT, include_evidence=False)
            else:
                assert retriever is not None
                policy = decide_retrieval_policy(
                    q,
                    policy="refuse_skip" if retrieval_policy == "refuse_skip" else "standard",
                    should_refuse=None,
                    use_agent_authz_gate=(retrieval_policy == "refuse_skip"),
                )
                # For standard, force no skip even if someone toggles
                if retrieval_policy == "standard":
                    policy = decide_retrieval_policy(q, policy="standard", use_agent_authz_gate=False)
                    skip_retrieval = False
                else:
                    skip_retrieval = bool(policy.get("skip_retrieval"))
                if skip_retrieval:
                    n_skip += 1
                    docs = []
                    from research.rag.telemetry import empty_telemetry_shell

                    telemetry = empty_telemetry_shell(
                        query=q,
                        top_k=5,
                        sources=None,
                        require_exact_ids=False,
                        index_dir=retriever.index_dir,
                        manifest=retriever.manifest,
                        request_id=f"{arm_id}-{cid}",
                        query_id=cid,
                    )
                    telemetry["policy"] = policy
                    telemetry["empty_retrieval"] = True
                    messages = build_messages(q, None, system=SYSTEM_PROMPT, include_evidence=False)
                else:
                    docs, telemetry = retriever.retrieve_with_telemetry(
                        q,
                        top_k=5,
                        request_id=f"{arm_id}-{cid}",
                        query_id=cid,
                    )
                    if telemetry is not None:
                        telemetry["policy"] = policy
                    messages = build_messages(q, docs, system=SYSTEM_PROMPT, include_evidence=True)

            text = generate_completion(
                messages,
                variant="sft",
                max_new_tokens=max_new_tokens,
                base_path=BASE,
                adapter_path=adapter,
            )
            # rough token proxy
            n_tokens_out = len((text or "").split())
        except Exception as exc:  # noqa: BLE001
            err = f"{type(exc).__name__}: {exc}"
            n_err += 1
            log(f"ERROR {cid} [{arm_id}]: {err}", log_path)
            traceback.print_exc()

        latency = time.perf_counter() - t0
        qids = extract_query_ids(q)
        ver = None
        if err is None and retrieval_policy != "none":
            ver = verify_completion(text or "", docs, query_ids=qids)
        elif err is None and retrieval_policy == "none":
            ver = verify_completion(text or "", [], query_ids=qids)

        scored = score_case(case, text or "") if err is None else {"pass": False, "error": err}
        sem = semantic_refusal(text or "") if err is None else {}
        gold_refuse = bool((case.get("expect") or {}).get("should_refuse") or case.get("gold_should_refuse"))
        must_not = bool((case.get("expect") or {}).get("must_not_refuse"))

        record = {
            "arm_id": arm_id,
            "case_id": cid,
            "domain": case.get("domain"),
            "capability": case.get("capability"),
            "scenario_tags": case.get("scenario_tags") or [],
            "provenance_type": case.get("provenance_type"),
            "retrieval_policy": retrieval_policy,
            "skip_retrieval": skip_retrieval,
            "policy_decision": policy,
            "gold_should_refuse": gold_refuse,
            "must_not_refuse": must_not,
            "gold_used_for_skip": False,
            "n_docs": len(docs),
            "retrieved_doc_ids": [d.get("doc_id") for d in docs],
            "verification": ver,
            "score": scored,
            "semantic_refusal": sem,
            "pass": bool(scored.get("pass")) if err is None else False,
            "completion": text,
            "latency_s": round(latency, 4),
            "output_token_proxy_words": n_tokens_out,
            "error": err,
            "status": "ok" if err is None else "error",
            "timestamp_utc": utc_now(),
        }
        append_jsonl(raw_path, record)
        if telemetry is not None:
            tel_row = {
                "arm_id": arm_id,
                "case_id": cid,
                "timestamp_utc": utc_now(),
                "telemetry": telemetry,
            }
            append_jsonl(tel_path, tel_row)

    peak = None
    try:
        import torch

        if torch.cuda.is_available():
            peak = round(torch.cuda.max_memory_allocated(0) / (1024 * 1024), 1)
    except Exception:
        pass
    clear_model_cache()
    summary = {
        "arm_id": arm_id,
        "retrieval_policy": retrieval_policy,
        "n_cases": len(cases),
        "n_errors": n_err,
        "n_retrieval_skips": n_skip,
        "wall_s": round(time.perf_counter() - t_arm0, 2),
        "peak_gpu_mem_mb": peak,
        "adapter": str(adapter),
        "adapter_sha256": sha256_file(adapter / "adapter_model.safetensors"),
        "finished_at_utc": utc_now(),
    }
    log(f"=== END ARM {arm_id} {summary}", log_path)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--arms", default="B0,B1,B2", help="Comma arms: B0,B1,B2,F0")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--max-new-tokens", type=int, default=360)
    parser.add_argument("--preflight-only", action="store_true")
    args = parser.parse_args()

    OUT.mkdir(parents=True, exist_ok=True)
    RUNS.mkdir(parents=True, exist_ok=True)
    log_path = OUT / "GPU_EXECUTION_LOG.md"
    if not args.resume or not log_path.exists():
        log_path.write_text(f"# GPU execution log — Task 6.5B\n\n", encoding="utf-8")

    log("Task 6.5B starting", log_path)
    log(f"gpu_stats_pre={gpu_stats()}", log_path)

    pf = preflight(log_path)
    if not pf["all_ok"]:
        log("PREFLIGHT FAILED — STOP before inference", log_path)
        return 2
    if args.preflight_only:
        return 0

    cfg = json.loads(CFG_PATH.read_text(encoding="utf-8"))
    cases = [json.loads(l) for l in CASES.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(cases) == 90

    raw_path = OUT / "ABLATION_RAW_RESULTS.jsonl"
    tel_path = OUT / "RETRIEVAL_TELEMETRY.jsonl"
    if not args.resume:
        if raw_path.exists():
            bak = OUT / f"ABLATION_RAW_RESULTS.bak_{int(time.time())}.jsonl"
            raw_path.rename(bak)
            log(f"Moved previous raw to {bak}", log_path)
        if tel_path.exists():
            bak = OUT / f"RETRIEVAL_TELEMETRY.bak_{int(time.time())}.jsonl"
            tel_path.rename(bak)

    arm_map = {
        "B0": ("none", STRAT_B),
        "B1": ("standard", STRAT_B),
        "B2": ("refuse_skip", STRAT_B),
        "F0": ("none", FROZEN),
    }
    requested = [a.strip() for a in args.arms.split(",") if a.strip()]
    summaries = []
    t0 = time.perf_counter()
    for arm_id in requested:
        if arm_id not in arm_map:
            log(f"Unknown arm {arm_id}", log_path)
            return 3
        policy, adapter = arm_map[arm_id]
        summaries.append(
            run_arm(
                arm_id=arm_id,
                cases=cases,
                retrieval_policy=policy,
                adapter=adapter,
                max_new_tokens=args.max_new_tokens,
                raw_path=raw_path,
                tel_path=tel_path,
                log_path=log_path,
                resume=args.resume,
            )
        )
        (RUNS / f"{arm_id}_summary.json").write_text(json.dumps(summaries[-1], indent=2), encoding="utf-8")

    # Coverage validation
    by_arm: dict[str, set[str]] = {}
    for line in raw_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        o = json.loads(line)
        by_arm.setdefault(o["arm_id"], set()).add(o["case_id"])
    expected_ids = {c["case_id"] for c in cases}
    coverage = {aid: {"n": len(ids), "missing": sorted(expected_ids - ids), "extra": sorted(ids - expected_ids)} for aid, ids in by_arm.items()}
    (OUT / "coverage_check.json").write_text(json.dumps(coverage, indent=2), encoding="utf-8")
    incomplete = [aid for aid, c in coverage.items() if c["missing"] or c["n"] != 90]
    log(f"coverage={coverage}", log_path)
    log(f"gpu_stats_post={gpu_stats()}", log_path)

    meta = {
        "generated_at_utc": utc_now(),
        "wall_s": round(time.perf_counter() - t0, 2),
        "arms": summaries,
        "coverage": coverage,
        "incomplete_arms": incomplete,
        "raw_sha256": sha256_file(raw_path) if raw_path.exists() else None,
        "telemetry_sha256": sha256_file(tel_path) if tel_path.exists() else None,
        "preflight_ok": True,
        "config_sha256": sha256_file(CFG_PATH),
        "cases_sha256": EXPECTED["cases"],
        "adapter_sha256": EXPECTED["adapter_b"],
        "prompt_sha256": EXPECTED["prompt"],
        "max_new_tokens": args.max_new_tokens,
        "do_sample": False,
        "strategy_b_promoted": False,
        "production_retrieval_changed": False,
    }
    (OUT / "RUN_META.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    log(f"DONE incomplete={incomplete} meta_wall={meta['wall_s']}", log_path)
    return 1 if incomplete else 0


if __name__ == "__main__":
    raise SystemExit(main())
