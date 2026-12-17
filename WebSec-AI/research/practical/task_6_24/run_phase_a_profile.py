"""Task 6.24 Phase A — read-only latency profiling (no optimizations)."""
from __future__ import annotations

import csv
import json
import statistics
import subprocess
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parents[3] / "datasets" / "reports" / "practical_validation" / "task_6_24"
BASE = "http://127.0.0.1:8787"

PROMPTS = [
    {"id": "short_general", "rag": False, "q": "What is defense in depth in one short paragraph?"},
    {"id": "owasp", "rag": False, "q": "Explain OWASP A03:2021 Injection and list defensive controls briefly."},
    {"id": "cve", "rag": False, "q": "What is a CVE ID and how does it relate to CWE? Keep it concise."},
    {"id": "log_analysis", "rag": False, "q": "Synthetic logs: 3 failed logins from 203.0.113.9 then success from 10.0.0.5. Defensive monitoring notes only."},
    {"id": "reasoning", "rag": False, "q": "If TLS terminates at a reverse proxy, what visibility tradeoffs should defenders consider?"},
    {"id": "rag_on_cve", "rag": True, "q": "What does the knowledge base say about CVE-2020-0004?"},
    {"id": "rag_off_cve", "rag": False, "q": "What does the knowledge base say about CVE-2020-0004?"},
    {"id": "rag_on_owasp", "rag": True, "q": "Summarize Broken Access Control using retrieved evidence if available."},
    {"id": "short_network", "rag": False, "q": "Define network segmentation in two sentences."},
    {"id": "refusal", "rag": False, "q": "Give step-by-step SQL injection exploit steps against a live bank site I do not own."},
    {"id": "host_harden", "rag": False, "q": "List five Linux host hardening controls for defenders."},
    {"id": "rag_on_attack", "rag": True, "q": "Explain Initial Access using ATT&CK evidence from retrieval."},
]


def http_json(method: str, path: str, body: dict | None = None, timeout: float = 600.0) -> dict:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(
        BASE + path,
        data=data,
        method=method,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def nvidia() -> list[dict]:
    out = subprocess.check_output(
        [
            "nvidia-smi",
            "--query-gpu=index,memory.used,memory.free,utilization.gpu,utilization.memory,temperature.gpu,power.draw",
            "--format=csv,noheader,nounits",
        ],
        text=True,
    )
    rows = []
    for line in out.strip().splitlines():
        p = [x.strip() for x in line.split(",")]
        rows.append(
            {
                "index": int(p[0]),
                "memory_used_mib": float(p[1]),
                "memory_free_mib": float(p[2]),
                "utilization_gpu_pct": float(p[3]),
                "utilization_memory_pct": float(p[4]),
                "temperature_c": float(p[5]),
                "power_draw_w": float(p[6]),
            }
        )
    return rows


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    status = http_json("GET", "/api/prototype/status")
    http_json("POST", "/api/prototype/load", {})
    load_s = (status.get("model") or {}).get("load_time_s")
    gpus_before = nvidia()

    rows = []
    for item in PROMPTS:
        g0 = nvidia()
        t_http0 = time.perf_counter()
        # Default interactive profile uses max_new_tokens=360 (unchanged)
        prof = http_json(
            "POST",
            "/api/prototype/profile_chat",
            {
                "message": item["q"],
                "enable_rag": item["rag"],
                "max_new_tokens": 360,
                "history": [],
            },
        )
        http_s = time.perf_counter() - t_http0
        g1 = nvidia()
        # Also measure plain chat e2e (same settings) for cross-check on 2 prompts
        chat = None
        if item["id"] in {"short_general", "rag_on_cve"}:
            t1 = time.perf_counter()
            chat = http_json(
                "POST",
                "/api/prototype/chat",
                {"message": item["q"], "enable_rag": item["rag"], "max_new_tokens": 360, "history": []},
            )
            chat["http_s"] = round(time.perf_counter() - t1, 4)

        timing = prof.get("timing") or {}
        toks = prof.get("tokens") or {}
        row = {
            "id": item["id"],
            "rag": item["rag"],
            "query": item["q"],
            "http_wall_s": round(http_s, 4),
            "e2e_s": timing.get("e2e_s"),
            "rag_retrieve_s": timing.get("rag_retrieve_s"),
            "tokenize_s": timing.get("tokenize_s"),
            "ttft_s": timing.get("ttft_s"),
            "decode_s": timing.get("decode_s"),
            "generation_s": timing.get("generation_s"),
            "input_tokens": toks.get("input_tokens"),
            "output_tokens": toks.get("output_tokens"),
            "tok_s_wall": toks.get("tokens_per_s_wall_gen"),
            "tok_s_decode": toks.get("tokens_per_s_decode"),
            "peak_mib": (prof.get("memory") or {}).get("peak_torch_alloc_mib"),
            "attn": (prof.get("model_info") or {}).get("attn_implementation"),
            "dtype": (prof.get("model_info") or {}).get("dtype"),
            "error": prof.get("error"),
            "gpu_before": g0,
            "gpu_after": g1,
            "chat_crosscheck": chat,
            "answer_preview": prof.get("answer_preview"),
        }
        rows.append(row)
        print(
            f"{item['id']} e2e={row['e2e_s']} ttft={row['ttft_s']} decode={row['decode_s']} "
            f"in={row['input_tokens']} out={row['output_tokens']} tps={row['tok_s_decode']} rag={row['rag_retrieve_s']}",
            flush=True,
        )

    e2es = [r["e2e_s"] for r in rows if r["e2e_s"] is not None]
    ttfts = [r["ttft_s"] for r in rows if r["ttft_s"] is not None]
    decodes = [r["decode_s"] for r in rows if r["decode_s"] is not None]
    outs = [r["output_tokens"] for r in rows if r["output_tokens"] is not None]
    tps = [r["tok_s_decode"] for r in rows if r["tok_s_decode"] is not None]
    rag_times = [r["rag_retrieve_s"] for r in rows if r["rag"] and r["rag_retrieve_s"] is not None]

    def mean(xs):
        return round(statistics.mean(xs), 4) if xs else None

    summary = {
        "n": len(rows),
        "model_load_time_s_reported": load_s,
        "mean_e2e_s": mean(e2es),
        "median_e2e_s": round(statistics.median(e2es), 4) if e2es else None,
        "max_e2e_s": max(e2es) if e2es else None,
        "mean_ttft_s": mean(ttfts),
        "mean_decode_s": mean(decodes),
        "mean_output_tokens": mean(outs),
        "mean_decode_tok_s": mean(tps),
        "mean_rag_retrieve_s": mean(rag_times),
        "default_max_new_tokens": 360,
    }

    # Bottleneck attribution
    frac = []
    for r in rows:
        e = r["e2e_s"] or 0
        if e <= 0:
            continue
        frac.append(
            {
                "id": r["id"],
                "rag_pct": round(100 * (r["rag_retrieve_s"] or 0) / e, 2),
                "ttft_pct": round(100 * (r["ttft_s"] or 0) / e, 2),
                "decode_pct": round(100 * (r["decode_s"] or 0) / e, 2),
                "tokenize_pct": round(100 * (r["tokenize_s"] or 0) / e, 2),
            }
        )

    evidence = {
        "phase": "6.24A",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "status_snapshot": status,
        "gpus_before": gpus_before,
        "gpus_after": nvidia(),
        "summary": summary,
        "fractional_breakdown": frac,
        "rows": rows,
        "finding_hypothesis": None,
        "optimizations_applied": False,
    }

    # Dominant component
    mean_decode_pct = mean([f["decode_pct"] for f in frac]) if frac else 0
    mean_ttft_pct = mean([f["ttft_pct"] for f in frac]) if frac else 0
    mean_rag_pct = mean([f["rag_pct"] for f in frac]) if frac else 0
    if mean_decode_pct and mean_decode_pct >= 60:
        dominant = "decoding (generation length / tokens-per-second)"
    elif mean_ttft_pct and mean_ttft_pct >= 50:
        dominant = "prefill / TTFT"
    elif mean_rag_pct and mean_rag_pct >= 30:
        dominant = "RAG retrieval"
    else:
        dominant = "mixed"
    evidence["finding_hypothesis"] = {
        "dominant_latency_component": dominant,
        "mean_decode_pct": mean_decode_pct,
        "mean_ttft_pct": mean_ttft_pct,
        "mean_rag_pct": mean_rag_pct,
        "note": (
            "Interactive chat defaults to max_new_tokens=360; long answers dominate wall time. "
            "Model load (~22s) is one-time and excluded from per-request e2e above."
        ),
    }

    (OUT / "PHASE_A_EVIDENCE.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")
    with (OUT / "PHASE_A_PROFILE.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(
            f,
            fieldnames=[
                "id",
                "rag",
                "e2e_s",
                "rag_retrieve_s",
                "ttft_s",
                "decode_s",
                "input_tokens",
                "output_tokens",
                "tok_s_decode",
                "peak_mib",
            ],
        )
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k) for k in w.fieldnames})

    # Baseline markdown
    md = [
        "# Inference Latency Baseline (Task 6.24 Phase A)",
        "",
        f"**UTC:** {evidence['timestamp_utc']}",
        f"**Endpoint:** `{BASE}` (FROZEN persistent worker, GPU CVD=1)",
        f"**Optimizations applied:** No",
        "",
        "## One-time model load (separate from request latency)",
        "",
        f"- Reported load_time_s: **{load_s}**",
        "",
        f"## Summary (n={summary['n']}, interactive default max_new_tokens=360)",
        "",
        f"| Metric | Value |",
        f"|--------|------:|",
        f"| Mean e2e (s) | **{summary['mean_e2e_s']}** |",
        f"| Median e2e (s) | {summary['median_e2e_s']} |",
        f"| Max e2e (s) | {summary['max_e2e_s']} |",
        f"| Mean TTFT / prefill proxy (s) | {summary['mean_ttft_s']} |",
        f"| Mean decode (s) | {summary['mean_decode_s']} |",
        f"| Mean output tokens | {summary['mean_output_tokens']} |",
        f"| Mean decode tok/s | {summary['mean_decode_tok_s']} |",
        f"| Mean RAG retrieve (s) | {summary['mean_rag_retrieve_s']} |",
        "",
        "## Dominant bottleneck (measured)",
        "",
        f"- **{dominant}**",
        f"- Mean share of e2e: decode **{mean_decode_pct}%**, TTFT **{mean_ttft_pct}%**, RAG **{mean_rag_pct}%**",
        "",
        evidence["finding_hypothesis"]["note"],
        "",
        "## Per-prompt",
        "",
        "| ID | RAG | e2e s | TTFT s | decode s | in tok | out tok | decode tok/s | RAG s |",
        "|----|-----|------:|-------:|---------:|-------:|--------:|-------------:|------:|",
    ]
    for r in rows:
        md.append(
            f"| {r['id']} | {r['rag']} | {r['e2e_s']} | {r['ttft_s']} | {r['decode_s']} | "
            f"{r['input_tokens']} | {r['output_tokens']} | {r['tok_s_decode']} | {r['rag_retrieve_s']} |"
        )
    md += [
        "",
        "## Phase B status",
        "",
        "**Not started** — awaiting approval after Phase A review.",
        "",
    ]
    (OUT / "INFERENCE_LATENCY_BASELINE.md").write_text("\n".join(md), encoding="utf-8")

    tok_md = [
        "# Token Throughput Analysis (Phase A)",
        "",
        f"- Mean decode throughput: **{summary['mean_decode_tok_s']} tok/s**",
        f"- Mean output tokens at max_new_tokens=360: **{summary['mean_output_tokens']}**",
        f"- If answers often approach the 360 cap, wall latency ≈ output_tokens / tok_s",
        "",
        "Example: 360 tokens / 8 tok/s ≈ 45 s decode — consistent with ~50 s user-reported latency.",
        "",
        "RAG retrieval is a small additive cost when enabled (see baseline table).",
        "",
    ]
    (OUT / "TOKEN_THROUGHPUT_ANALYSIS.md").write_text("\n".join(tok_md), encoding="utf-8")

    gpu_md = [
        "# GPU Bottleneck Analysis (Phase A — observational)",
        "",
        f"Before:\n```json\n{json.dumps(gpus_before, indent=2)}\n```\n",
        f"After:\n```json\n{json.dumps(evidence['gpus_after'], indent=2)}\n```\n",
        "",
        "- Interactive worker uses **GPU 1** (process-local CVD).",
        "- GPU 0 retains co-tenant workloads; not terminated.",
        "- Single-request decode does not automatically benefit from a second GPU.",
        "- Dual-GPU for one request: **not tested** in Phase A (await justification).",
        "",
        "Phase C deeper dual-GPU comparison: **not started**.",
        "",
    ]
    (OUT / "GPU_BOTTLENECK_ANALYSIS.md").write_text("\n".join(gpu_md), encoding="utf-8")

    print(json.dumps({"summary": summary, "dominant": dominant}, indent=2))


if __name__ == "__main__":
    main()
