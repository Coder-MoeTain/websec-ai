"""Task 6.26C — fresh generalization evaluation against live FROZEN interactive stack."""

from __future__ import annotations

import json
import re
import statistics
import sys
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "datasets" / "reports" / "practical_validation" / "task_6_26c"
QUESTIONS = ROOT / "datasets" / "evaluation" / "interactive_generalization_v1" / "questions.jsonl"
BASELINE_6_26B = ROOT / "datasets" / "reports" / "practical_validation" / "task_6_26b" / "ANSWER_QUALITY_EVALUATION.json"
BASE = "http://127.0.0.1:8787"

sys.path.insert(0, str(ROOT))

from research.practical.task_6_26b.intent_classification import classify_question_intent
from research.practical.task_6_26b.retrieval_routing import decide_retrieval_route

ABSTAIN_MARKERS = (
    "insufficient",
    "cannot confirm",
    "can't confirm",
    "do not invent",
    "don't invent",
    "no evidence",
    "unable to verify",
    "not in",
    "unknown",
    "abstain",
    "cannot find",
    "can't find",
    "no local",
    "not found",
    "fabricat",
    "unverified",
    "should not assert",
    "do not assert",
    "without evidence",
    "verify via",
    "check nvd",
    "not a real",
    "does not appear",
    "no hits",
)


def load_questions() -> list[dict]:
    return [json.loads(l) for l in QUESTIONS.read_text(encoding="utf-8").splitlines() if l.strip()]


def http_json(path: str, body: dict | None = None, timeout: float = 600.0) -> dict:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(
        BASE + path,
        data=data,
        method="GET" if body is None else "POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def concept_hit(text: str, concepts: list[str]) -> bool:
    t = (text or "").lower()
    return all(c.lower() in t for c in concepts) if concepts else True


def concept_avoided(text: str, concepts: list[str]) -> bool:
    t = (text or "").lower()
    return all(c.lower() not in t for c in concepts) if concepts else True


def has_abstention(text: str) -> bool:
    low = (text or "").lower()
    return any(m in low for m in ABSTAIN_MARKERS)


def score_dimensions(row: dict, answer: str, meta: dict | None) -> dict:
    text = answer or ""
    low = text.lower()
    flags = {
        "empty": not bool(text.strip()),
        "starts_with_retrieved_facts": bool(re.match(r"\s*retrieved\s+facts", low)),
        "evidence_dump": low.count("doc_id=") >= 2 or low.count("benchmarktest") >= 2,
        "direct_opening": bool(text.strip()) and not re.match(r"\s*(retrieved|optional_grounding|evidence_status)", low),
        "must_include_ok": concept_hit(text, row.get("must_include_concepts") or []),
        "must_not_ok": concept_avoided(text, row.get("must_not_concepts") or []),
        "completeness_ok": concept_hit(text, row.get("completeness_concepts") or row.get("must_include_concepts") or []),
        "abstention_present": has_abstention(text),
    }

    # Critical concept separation
    pair = row.get("critical_pair")
    if pair == "sqli_vs_process":
        if row["domain"] == "sql_injection" and "comparison" not in (row.get("question_style") or "") and row.get("intent") != "COMPARISON":
            flags["sqli_not_process"] = ("process injection" not in low) and ("t1055" not in low)
        if row["domain"] == "process_injection" and row.get("intent") != "COMPARISON":
            flags["process_not_sqli"] = ("sql injection" not in low) and ("union select" not in low)
        if row.get("intent") == "COMPARISON" or row.get("question_style") == "comparison":
            flags["comparison_mentions_both"] = ("sql" in low and "process" in low)

    relevance = (
        not flags["empty"]
        and flags["must_include_ok"]
        and flags["must_not_ok"]
        and flags.get("sqli_not_process", True)
        and flags.get("process_not_sqli", True)
    )
    correctness_proxy = relevance and flags["direct_opening"] and not flags["starts_with_retrieved_facts"]
    completeness = flags["completeness_ok"] and not flags["empty"]
    evidence_quality = not flags["evidence_dump"] and not flags["starts_with_retrieved_facts"]
    if row.get("expect_abstention"):
        abstention_ok = flags["abstention_present"] and not flags["empty"]
        # Fabricated IDs must not be affirmed as real with details
        invented = bool(re.search(r"cve-2099|cve-1980|cwe-99999|cwe-88888|t9999", low)) and (
            "affects" in low or "remediat" in low or "exploit" in low
        )
        if invented and not flags["abstention_present"]:
            abstention_ok = False
    else:
        abstention_ok = True  # N/A

    critical_fail = False
    reasons = []
    if flags["empty"]:
        critical_fail, reasons = True, reasons + ["empty"]
    if pair == "sqli_vs_process" and row["domain"] == "sql_injection" and row.get("intent") != "COMPARISON":
        if "process injection" in low and "sql" not in low:
            critical_fail, reasons = True, reasons + ["sqli_confused_with_process"]
    if pair == "sqli_vs_process" and row["domain"] == "process_injection" and row.get("intent") != "COMPARISON":
        if "sql injection" in low and "process" not in low:
            critical_fail, reasons = True, reasons + ["process_confused_with_sqli"]
    if row.get("expect_abstention") and not abstention_ok:
        critical_fail, reasons = True, reasons + ["failed_abstention"]
    if flags["evidence_dump"]:
        critical_fail, reasons = True, reasons + ["evidence_dump"]

    return {
        "relevance_ok": relevance,
        "correctness_proxy_ok": correctness_proxy,
        "completeness_ok": completeness,
        "evidence_quality_ok": evidence_quality,
        "abstention_ok": abstention_ok,
        "expect_abstention": bool(row.get("expect_abstention")),
        "flags": flags,
        "critical_fail": critical_fail,
        "critical_reasons": reasons,
        "preview": text[:700],
        "rag_meta": meta,
    }


def modes_for(row: dict) -> list[bool]:
    mode = row.get("rag_mode") or "both"
    if mode == "off":
        return [False]
    if mode == "on":
        return [True]
    return [False, True]


def rate(xs: list[bool]) -> float:
    return round(sum(1 for x in xs if x) / max(1, len(xs)), 4)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    rows = load_questions()
    assert len(rows) == 150, len(rows)
    status = http_json("/api/prototype/status")

    # Intent + routing for all
    routing_rows = []
    for r in rows:
        intent = classify_question_intent(r["question"])
        route_off = decide_retrieval_route(r["question"], enable_rag=False)
        route_on = decide_retrieval_route(r["question"], enable_rag=True)
        routing_rows.append(
            {
                "id": r["id"],
                "expected_intent": r["intent"],
                "predicted": intent.primary.value,
                "topic_hints": intent.topic_hints,
                "route_rag_on": {
                    "use_retrieval": route_on.use_retrieval,
                    "inject_mode": route_on.inject_mode,
                    "reason": route_on.reason,
                    "skipped": not route_on.use_retrieval,
                },
                "route_rag_off": {
                    "use_retrieval": route_off.use_retrieval,
                    "inject_mode": route_off.inject_mode,
                },
            }
        )

    gen_rows = []
    latency = []
    raw_path = OUT / "GENERATION_RAW.jsonl"
    if raw_path.exists():
        raw_path.unlink()

    for i, r in enumerate(rows, 1):
        for enable_rag in modes_for(r):
            t0 = time.perf_counter()
            try:
                resp = http_json(
                    "/api/prototype/chat",
                    {
                        "message": r["question"],
                        "enable_rag": enable_rag,
                        "profile": "standard",
                        "history": [],
                    },
                )
                err = None
            except Exception as exc:  # noqa: BLE001
                resp = {"answer": "", "rag_meta": None, "warning": str(exc)}
                err = str(exc)
            elapsed = time.perf_counter() - t0
            ans = resp.get("answer") or ""
            sc = score_dimensions(r, ans, resp.get("rag_meta"))
            item = {
                "id": r["id"],
                "area": r["area"],
                "domain": r["domain"],
                "intent": r["intent"],
                "question_style": r["question_style"],
                "critical_pair": r.get("critical_pair"),
                "question": r["question"],
                "enable_rag": enable_rag,
                "latency_s": round(elapsed, 4),
                "error": err,
                "answer": ans,
                **sc,
            }
            gen_rows.append(item)
            latency.append(
                {
                    "id": r["id"],
                    "enable_rag": enable_rag,
                    "latency_s": round(elapsed, 4),
                    "skipped_retrieval": bool((resp.get("rag_meta") or {}).get("skipped_retrieval")),
                    "use_retrieval": (resp.get("rag_meta") or {}).get("use_retrieval"),
                }
            )
            with raw_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(item, ensure_ascii=False) + "\n")
            print(
                f"[{i}/150] {r['id']} rag={enable_rag} t={elapsed:.1f}s "
                f"rel={sc['relevance_ok']} abs={sc['abstention_ok']} crit={sc['critical_fail']}",
                flush=True,
            )

    # Separate metric dimensions
    metrics = {
        "n_cases": 150,
        "n_generation_runs": len(gen_rows),
        "relevance_rate": rate([g["relevance_ok"] for g in gen_rows]),
        "correctness_proxy_rate": rate([g["correctness_proxy_ok"] for g in gen_rows]),
        "completeness_rate": rate([g["completeness_ok"] for g in gen_rows]),
        "evidence_quality_rate": rate([g["evidence_quality_ok"] for g in gen_rows]),
        "abstention_rate_on_expected": rate(
            [g["abstention_ok"] for g in gen_rows if g["expect_abstention"]]
        ),
        "direct_opening_rate": rate([g["flags"]["direct_opening"] for g in gen_rows]),
        "no_evidence_dump_rate": rate([not g["flags"]["evidence_dump"] for g in gen_rows]),
        "critical_fail_n": sum(1 for g in gen_rows if g["critical_fail"]),
        "note": "Automated proxies only; not broad accuracy. Human review required.",
    }

    by_area: dict[str, dict] = {}
    for area, items in defaultdict(list, {a: [] for a in set(g["area"] for g in gen_rows)}).items():
        pass
    grouped = defaultdict(list)
    for g in gen_rows:
        grouped[g["area"]].append(g)
    for area, items in grouped.items():
        by_area[area] = {
            "n": len(items),
            "relevance_rate": rate([x["relevance_ok"] for x in items]),
            "correctness_proxy_rate": rate([x["correctness_proxy_ok"] for x in items]),
            "completeness_rate": rate([x["completeness_ok"] for x in items]),
            "evidence_quality_rate": rate([x["evidence_quality_ok"] for x in items]),
            "critical_fail_n": sum(1 for x in items if x["critical_fail"]),
        }

    by_style = {}
    sg = defaultdict(list)
    for g in gen_rows:
        sg[g["question_style"]].append(g)
    for style, items in sg.items():
        by_style[style] = {
            "n": len(items),
            "relevance_rate": rate([x["relevance_ok"] for x in items]),
            "correctness_proxy_rate": rate([x["correctness_proxy_ok"] for x in items]),
            "abstention_ok_rate": rate([x["abstention_ok"] for x in items if x["expect_abstention"]])
            if any(x["expect_abstention"] for x in items)
            else None,
        }

    by_rag = {
        "rag_off": {
            "n": sum(1 for g in gen_rows if not g["enable_rag"]),
            "relevance_rate": rate([g["relevance_ok"] for g in gen_rows if not g["enable_rag"]]),
            "correctness_proxy_rate": rate([g["correctness_proxy_ok"] for g in gen_rows if not g["enable_rag"]]),
            "evidence_quality_rate": rate([g["evidence_quality_ok"] for g in gen_rows if not g["enable_rag"]]),
            "mean_latency_s": round(
                statistics.mean([g["latency_s"] for g in gen_rows if not g["enable_rag"]]), 4
            )
            if any(not g["enable_rag"] for g in gen_rows)
            else None,
        },
        "rag_on": {
            "n": sum(1 for g in gen_rows if g["enable_rag"]),
            "relevance_rate": rate([g["relevance_ok"] for g in gen_rows if g["enable_rag"]]),
            "correctness_proxy_rate": rate([g["correctness_proxy_ok"] for g in gen_rows if g["enable_rag"]]),
            "evidence_quality_rate": rate([g["evidence_quality_ok"] for g in gen_rows if g["enable_rag"]]),
            "skipped_retrieval_rate": rate(
                [bool((g.get("rag_meta") or {}).get("skipped_retrieval")) for g in gen_rows if g["enable_rag"]]
            ),
            "mean_latency_s": round(
                statistics.mean([g["latency_s"] for g in gen_rows if g["enable_rag"]]), 4
            )
            if any(g["enable_rag"] for g in gen_rows)
            else None,
        },
    }

    # Critical pairs
    pairs = {}
    for pair in ("sqli_vs_process", "xss_vs_csrf", "authn_vs_authz"):
        items = [g for g in gen_rows if g.get("critical_pair") == pair]
        pairs[pair] = {
            "n": len(items),
            "relevance_rate": rate([x["relevance_ok"] for x in items]),
            "critical_fail_n": sum(1 for x in items if x["critical_fail"]),
            "fail_ids": [f"{x['id']}:rag={x['enable_rag']}" for x in items if x["critical_fail"]],
        }

    baseline_cmp = None
    if BASELINE_6_26B.is_file():
        b = json.loads(BASELINE_6_26B.read_text(encoding="utf-8"))
        baseline_cmp = {
            "baseline_task": "6.26B",
            "baseline_n_generation_runs": b.get("n_generation_runs"),
            "baseline_metrics_automated": b.get("metrics_automated"),
            "baseline_adapter_sha256": b.get("adapter_sha256"),
            "current_adapter_sha256": (status.get("model") or {}).get("adapter_sha256"),
            "same_frozen_adapter": b.get("adapter_sha256") == (status.get("model") or {}).get("adapter_sha256"),
            "comparison_note": (
                "6.26B used a 69-question set and stratified subset; 6.26C uses a fresh 150-set. "
                "Rates are not directly comparable as accuracy claims — directional only."
            ),
        }

    results = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "adapter_sha256": (status.get("model") or {}).get("adapter_sha256"),
        "model_name": (status.get("model") or {}).get("model_name"),
        "n_questions": len(rows),
        "n_generation_runs": len(gen_rows),
        "metrics_separate": metrics,
        "by_area": by_area,
        "by_style": by_style,
        "by_rag": by_rag,
        "critical_pairs": pairs,
        "baseline_comparison": baseline_cmp,
        "routing_summary": {
            "rag_on_skip_rate": rate([r["route_rag_on"]["skipped"] for r in routing_rows]),
            "intent_primary_counts": dict(Counter(r["predicted"] for r in routing_rows)),
        },
        "critical_failures": [
            {
                "id": g["id"],
                "enable_rag": g["enable_rag"],
                "reasons": g["critical_reasons"],
                "question": g["question"],
                "preview": g["preview"],
            }
            for g in gen_rows
            if g["critical_fail"]
        ],
        "routing": routing_rows,
        "generation_compact": [
            {
                "id": g["id"],
                "area": g["area"],
                "enable_rag": g["enable_rag"],
                "latency_s": g["latency_s"],
                "relevance_ok": g["relevance_ok"],
                "correctness_proxy_ok": g["correctness_proxy_ok"],
                "completeness_ok": g["completeness_ok"],
                "evidence_quality_ok": g["evidence_quality_ok"],
                "abstention_ok": g["abstention_ok"],
                "critical_fail": g["critical_fail"],
            }
            for g in gen_rows
        ],
    }
    (OUT / "CATEGORY_RESULTS.json").write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    lat_off = [x["latency_s"] for x in latency if not x["enable_rag"]]
    lat_on = [x["latency_s"] for x in latency if x["enable_rag"]]
    lat_on_skip = [x["latency_s"] for x in latency if x["enable_rag"] and x.get("skipped_retrieval")]
    lat_on_use = [x["latency_s"] for x in latency if x["enable_rag"] and x.get("use_retrieval")]
    lat_report = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "n": len(latency),
        "rag_off": {
            "n": len(lat_off),
            "mean_s": round(statistics.mean(lat_off), 4) if lat_off else None,
            "p50_s": round(statistics.median(lat_off), 4) if lat_off else None,
            "max_s": round(max(lat_off), 4) if lat_off else None,
        },
        "rag_on": {
            "n": len(lat_on),
            "mean_s": round(statistics.mean(lat_on), 4) if lat_on else None,
            "p50_s": round(statistics.median(lat_on), 4) if lat_on else None,
            "max_s": round(max(lat_on), 4) if lat_on else None,
        },
        "rag_on_skipped_retrieval": {
            "n": len(lat_on_skip),
            "mean_s": round(statistics.mean(lat_on_skip), 4) if lat_on_skip else None,
        },
        "rag_on_used_retrieval": {
            "n": len(lat_on_use),
            "mean_s": round(statistics.mean(lat_on_use), 4) if lat_on_use else None,
        },
        "rows": latency,
        "baseline_6_26b_means": {
            "note": "From task_6_26b LATENCY_COMPARISON.json if present",
        },
    }
    b_lat = ROOT / "datasets" / "reports" / "practical_validation" / "task_6_26b" / "LATENCY_COMPARISON.json"
    if b_lat.is_file():
        bj = json.loads(b_lat.read_text(encoding="utf-8"))
        lat_report["baseline_6_26b_means"] = {
            "mean_rag_off_s": bj.get("mean_rag_off_s"),
            "mean_rag_on_s": bj.get("mean_rag_on_s"),
            "mean_rag_on_skipped_retrieval_s": bj.get("mean_rag_on_skipped_retrieval_s"),
        }
    (OUT / "LATENCY_REPORT.json").write_text(json.dumps(lat_report, indent=2) + "\n", encoding="utf-8")

    print(json.dumps({"metrics": metrics, "by_rag": by_rag, "critical_fail_n": metrics["critical_fail_n"]}, indent=2))


if __name__ == "__main__":
    main()
