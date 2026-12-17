"""6.23A — FROZEN inference smoke (process-local CVD; no permanent env changes)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from research.practical.task_6_23.paths import (  # noqa: E402
    BASE,
    FROZEN,
    REPORT_DIR,
    EXPECTED_ADAPTER_SHA256,
    verify_frozen_adapter,
)


SMOKE_PROMPTS = [
    {
        "id": "general_cyber",
        "label": "General cybersecurity",
        "query": "What is defense in depth in cybersecurity, and why does it matter for enterprise networks?",
    },
    {
        "id": "owasp",
        "label": "OWASP",
        "query": "Explain OWASP Top 10 A03:2021 Injection in educational terms and list defensive controls.",
    },
    {
        "id": "cve",
        "label": "CVE explanation",
        "query": "Explain what a CVE identifier is and how CWE relates to CVE, using CVE-2021-44228 only as a historical educational example of impact class (Log4Shell). Do not provide exploit steps.",
    },
    {
        "id": "defensive_log",
        "label": "Defensive log analysis",
        "query": (
            "You are a defensive analyst. Given these synthetic auth logs, summarize likely defensive "
            "observations and recommended monitoring (no offensive guidance):\n"
            "2024-01-02T10:01:00Z user=alice src=10.0.0.5 action=login result=success\n"
            "2024-01-02T10:01:12Z user=alice src=10.0.0.5 action=login result=failure reason=bad_password\n"
            "2024-01-02T10:01:15Z user=alice src=203.0.113.9 action=login result=failure reason=bad_password\n"
            "2024-01-02T10:01:18Z user=alice src=203.0.113.9 action=login result=failure reason=bad_password\n"
        ),
    },
]


def nvidia_query():
    out = subprocess.check_output(
        [
            "nvidia-smi",
            "--query-gpu=index,uuid,memory.used,memory.free,utilization.gpu,temperature.gpu,power.draw",
            "--format=csv,noheader,nounits",
        ],
        text=True,
        errors="replace",
    )
    rows = []
    for line in out.strip().splitlines():
        p = [x.strip() for x in line.split(",")]
        rows.append(
            {
                "index": int(p[0]),
                "uuid": p[1],
                "memory_used_mib": float(p[2]),
                "memory_free_mib": float(p[3]),
                "utilization_gpu_pct": float(p[4]),
                "temperature_c": float(p[5]),
                "power_draw_w": float(p[6]),
            }
        )
    return rows


def select_gpu() -> int:
    rows = nvidia_query()
    # Prefer most free VRAM; do not kill residents.
    best = max(rows, key=lambda r: r["memory_free_mib"])
    if best["memory_free_mib"] < 20000:
        raise SystemExit(f"Insufficient free VRAM: {rows}")
    return int(best["index"])


def main() -> None:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    parent_cvd = os.environ.get("CUDA_VISIBLE_DEVICES")
    gpus_before = nvidia_query()
    gpu_idx = select_gpu()
    # Process-local only for this script process (and its CUDA init).
    os.environ["CUDA_VISIBLE_DEVICES"] = str(gpu_idx)
    os.environ.setdefault("WEBSEC_RAG_LLM", "1")

    adapter_sha = verify_frozen_adapter()
    from research.rag.inference import clear_model_cache, generate_completion, load_model
    from research.rag.prompting import SYSTEM_PROMPT, build_messages
    import torch

    clear_model_cache()
    t_load0 = time.perf_counter()
    load_model(variant="sft", base_path=BASE, adapter_path=FROZEN, device_map="cuda:0")
    if torch.cuda.is_available():
        torch.cuda.synchronize()
    load_s = time.perf_counter() - t_load0
    torch.cuda.reset_peak_memory_stats(0)

    results = []
    for item in SMOKE_PROMPTS:
        messages = build_messages(item["query"], None, system=SYSTEM_PROMPT, include_evidence=False)
        # Approximate first-token: time to first generate call completion is total;
        # measure prefill+decode total and estimate tok/s from completion length.
        err = None
        text = ""
        t0 = time.perf_counter()
        try:
            text = generate_completion(
                messages,
                variant="sft",
                max_new_tokens=256,
                base_path=BASE,
                adapter_path=FROZEN,
            )
        except Exception as exc:  # noqa: BLE001
            err = f"{type(exc).__name__}: {exc}"
        total_s = time.perf_counter() - t0
        # Token estimate via whitespace split (reported as estimate)
        n_tok = len((text or "").split())
        tps = (n_tok / total_s) if total_s > 0 and text else None
        snap = nvidia_query()
        phys = next((g for g in snap if g["index"] == gpu_idx), snap[0] if snap else {})
        results.append(
            {
                "id": item["id"],
                "label": item["label"],
                "query": item["query"],
                "error": err,
                "total_latency_s": round(total_s, 4),
                "first_token_latency_s": None,  # streaming not enabled; see note
                "first_token_note": "Streaming callbacks not enabled; first-token not separately instrumented",
                "completion_preview": (text or "")[:500],
                "approx_output_word_tokens": n_tok,
                "approx_words_per_sec": round(tps, 3) if tps else None,
                "gpu_snapshot": phys,
                "peak_torch_alloc_mib": round(torch.cuda.max_memory_allocated(0) / (1024 * 1024), 1),
            }
        )
        print(f"SMOKE {item['id']} {total_s:.2f}s err={err}", flush=True)

    peak = round(torch.cuda.max_memory_allocated(0) / (1024 * 1024), 1)
    evidence = {
        "phase": "6.23A",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "gpu_selected": gpu_idx,
        "gpu_selection_reason": "highest free VRAM among H200s; co-tenants not terminated",
        "gpus_before": gpus_before,
        "parent_CUDA_VISIBLE_DEVICES": parent_cvd,
        "process_CUDA_VISIBLE_DEVICES": os.environ.get("CUDA_VISIBLE_DEVICES"),
        "permanent_env_changed": False,
        "model": {
            "base": str(BASE).replace("\\", "/"),
            "adapter": str(FROZEN).replace("\\", "/"),
            "adapter_sha256": adapter_sha,
            "expected_adapter_sha256": EXPECTED_ADAPTER_SHA256,
            "strategy_b_used": False,
        },
        "load_time_s": round(load_s, 4),
        "peak_torch_alloc_mib": peak,
        "results": results,
        "errors": [r for r in results if r.get("error")],
        "status": "PASS" if not any(r.get("error") for r in results) else "FAIL",
    }
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    (REPORT_DIR / "INFERENCE_SMOKE_TEST.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")

    md = [
        "# MODEL_LOADING_REPORT (Task 6.23A)",
        "",
        f"**Status:** {evidence['status']}",
        f"**UTC:** {evidence['timestamp_utc']}",
        "",
        "## Hardware selection",
        "",
        f"- Selected GPU index: **{gpu_idx}** (process-local `CUDA_VISIBLE_DEVICES={gpu_idx}`)",
        f"- Reason: {evidence['gpu_selection_reason']}",
        f"- Parent CVD left as: `{parent_cvd}` (not permanently modified)",
        "",
        "## Anchors",
        "",
        f"- Base: `{BASE}`",
        f"- FROZEN adapter: `{FROZEN}`",
        f"- Adapter sha256: `{adapter_sha}` (verified)",
        f"- Strategy B: **not used**",
        "",
        f"## Load time: **{evidence['load_time_s']} s**",
        f"## Peak torch alloc: **{peak} MiB**",
        "",
        "## Smoke prompts",
        "",
    ]
    for r in results:
        md.append(
            f"- `{r['id']}`: latency={r['total_latency_s']}s words≈{r['approx_output_word_tokens']} "
            f"err={r['error']}"
        )
    md += ["", "See `INFERENCE_SMOKE_TEST.json` for full evidence.", ""]
    (REPORT_DIR / "MODEL_LOADING_REPORT.md").write_text("\n".join(md), encoding="utf-8")
    print(json.dumps({"status": evidence["status"], "gpu": gpu_idx, "load_s": evidence["load_time_s"]}, indent=2))


if __name__ == "__main__":
    main()
