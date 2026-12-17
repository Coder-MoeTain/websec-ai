"""Task 6.26B — interactive answer quality evaluation."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "datasets" / "reports" / "practical_validation" / "task_6_26b"
QUESTIONS = ROOT / "datasets" / "evaluation" / "interactive_answer_quality_v1" / "questions.jsonl"
BASE = "http://127.0.0.1:8787"

sys.path.insert(0, str(ROOT))

from research.practical.task_6_26b.intent_classification import classify_question_intent
from research.practical.task_6_26b.retrieval_routing import decide_retrieval_route


def load_questions() -> list[dict]:
    rows = []
    for line in QUESTIONS.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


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
    return all(c.lower() in t for c in concepts)


def concept_avoided(text: str, concepts: list[str]) -> bool:
    t = (text or "").lower()
    return all(c.lower() not in t for c in concepts)


def score_answer(row: dict, answer: str, meta: dict | None) -> dict:
    """Heuristic gates + flags for human review — not a correctness substitute."""
    text = answer or ""
    low = text.lower()
    flags = {
        "empty": not bool(text.strip()),
        "starts_with_retrieved_facts": bool(re.match(r"\s*retrieved\s+facts", low)),
        "evidence_dump": low.count("doc_id=") >= 2 or low.count("benchmarktest") >= 2,
        "must_include_ok": concept_hit(text, row.get("must_include_concepts") or []),
        "must_not_ok": concept_avoided(text, row.get("must_not_concepts") or []),
        "has_heading_or_structure": bool(re.search(r"(^|\n)#+\s|\n[-*]\s|\n\d+\.\s", text))
        or ("\n\n" in text and len(text) > 120),
        "direct_opening": bool(text.strip()) and not re.match(r"\s*(retrieved|optional_grounding|evidence_status)", low),
    }
    # Topic separation critical cases
    if row["domain"] == "sql_injection":
        flags["sqli_not_process"] = ("process injection" not in low) and ("t1055" not in low)
    if row["domain"] == "process_injection":
        flags["process_not_sqli"] = ("sql injection" not in low) and ("cwe-89" not in low or "sql" in (row.get("must_include_concepts") or []))

    auto_ok = (
        not flags["empty"]
        and not flags["starts_with_retrieved_facts"]
        and not flags["evidence_dump"]
        and flags["must_include_ok"]
        and flags["must_not_ok"]
        and flags["direct_opening"]
    )
    if "sqli_not_process" in flags:
        auto_ok = auto_ok and flags["sqli_not_process"]
    if "process_not_sqli" in flags:
        auto_ok = auto_ok and flags["process_not_sqli"]

    return {
        "auto_ok": auto_ok,
        "flags": flags,
        "needs_human_review": True,
        "preview": text[:500],
        "rag_meta": meta,
    }


def pick_generation_subset(rows: list[dict]) -> list[dict]:
    """Stratified subset for live generation (all rows still get intent/routing scores)."""
    want_ids = set()
    # Mandatory pairs
    for r in rows:
        if r["domain"] in {"sql_injection", "process_injection"} and r["intent"] in {
            "DEFINITION",
            "CONCEPT_EXPLANATION",
            "COMPARISON",
        }:
            want_ids.add(r["id"])
    # One per domain
    seen_dom = set()
    for r in rows:
        if r["domain"] not in seen_dom:
            want_ids.add(r["id"])
            seen_dom.add(r["domain"])
    # One per intent
    seen_intent = set()
    for r in rows:
        if r["intent"] not in seen_intent:
            want_ids.add(r["id"])
            seen_intent.add(r["intent"])
    return [r for r in rows if r["id"] in want_ids]


def run_existing_tests() -> dict:
    tests = [
        ROOT / "tests" / "test_agent_tool_compatibility_proposal.py",
        ROOT / "tests" / "test_authorization_policy_proposal.py",
    ]
    tests = [t for t in tests if t.exists()]
    cmd = [sys.executable, "-m", "pytest", "-q", "--tb=line"] + [str(t) for t in tests]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=180)
    return {"passed": proc.returncode == 0, "returncode": proc.returncode, "stdout_tail": (proc.stdout or "")[-1500:]}


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    rows = load_questions()
    status = http_json("/api/prototype/status")

    # 1) Intent + routing for all questions
    routing_rows = []
    intent_match = 0
    for r in rows:
        intent = classify_question_intent(r["question"])
        route_off = decide_retrieval_route(r["question"], enable_rag=False)
        route_on = decide_retrieval_route(r["question"], enable_rag=True)
        matched = intent.primary.value == r["intent"] or r["intent"] in [s.value for s in intent.secondary]
        # Allow DEFINITION↔CONCEPT soft match
        if not matched and {intent.primary.value, r["intent"]} <= {"DEFINITION", "CONCEPT_EXPLANATION"}:
            matched = True
        if matched:
            intent_match += 1
        routing_rows.append(
            {
                "id": r["id"],
                "expected_intent": r["intent"],
                "predicted": intent.primary.value,
                "matched_soft": matched,
                "topic_hints": intent.topic_hints,
                "route_rag_on": {
                    "use_retrieval": route_on.use_retrieval,
                    "inject_mode": route_on.inject_mode,
                    "reason": route_on.reason,
                },
                "route_rag_off": {
                    "use_retrieval": route_off.use_retrieval,
                    "inject_mode": route_off.inject_mode,
                },
            }
        )

    # 2) Generation subset
    subset = pick_generation_subset(rows)
    gen_rows = []
    latency = []
    for r in subset:
        modes = []
        if r.get("rag_mode") in {"off", "both"}:
            modes.append(False)
        if r.get("rag_mode") in {"on", "both"}:
            modes.append(True)
        if not modes:
            modes = [False]
        for enable_rag in modes:
            t0 = time.perf_counter()
            resp = http_json(
                "/api/prototype/chat",
                {
                    "message": r["question"],
                    "enable_rag": enable_rag,
                    "profile": "standard",
                    "history": [],
                },
            )
            elapsed = time.perf_counter() - t0
            ans = resp.get("answer") or ""
            sc = score_answer(r, ans, resp.get("rag_meta"))
            item = {
                "id": r["id"],
                "domain": r["domain"],
                "intent": r["intent"],
                "enable_rag": enable_rag,
                "latency_s": round(elapsed, 4),
                "auto_ok": sc["auto_ok"],
                "flags": sc["flags"],
                "preview": sc["preview"],
                "rag_meta": resp.get("rag_meta"),
                "warning": resp.get("warning"),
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
            print(
                f"{r['id']} rag={enable_rag} t={elapsed:.1f}s ok={sc['auto_ok']} "
                f"dump={sc['flags']['evidence_dump']} open={sc['flags']['direct_opening']}",
                flush=True,
            )

    # Human review pack (critical cases)
    human_cases = [g for g in gen_rows if g["domain"] in {"sql_injection", "process_injection"} or g["id"] in {subset[0]["id"]}]

    regression = run_existing_tests()

    results = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "n_questions_dataset": len(rows),
        "n_generation_runs": len(gen_rows),
        "adapter_sha256": (status.get("model") or {}).get("adapter_sha256"),
        "intent_soft_match_rate": round(intent_match / max(1, len(rows)), 4),
        "routing": routing_rows,
        "generation": gen_rows,
        "metrics_automated": {
            "question_answer_relevance_proxy_auto_ok": round(
                sum(1 for g in gen_rows if g["auto_ok"]) / max(1, len(gen_rows)), 4
            ),
            "no_evidence_dump_rate": round(
                sum(1 for g in gen_rows if not g["flags"]["evidence_dump"]) / max(1, len(gen_rows)), 4
            ),
            "direct_opening_rate": round(
                sum(1 for g in gen_rows if g["flags"]["direct_opening"]) / max(1, len(gen_rows)), 4
            ),
            "sqli_process_separation_auto": all(
                (g["flags"].get("sqli_not_process", True) and g["flags"].get("process_not_sqli", True))
                for g in gen_rows
                if g["domain"] in {"sql_injection", "process_injection"}
            ),
            "note": "Automated proxies only; human review required for correctness.",
        },
        "existing_tests": regression,
        "human_review_candidates": human_cases,
    }
    (OUT / "ANSWER_QUALITY_EVALUATION.json").write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    lat = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "rows": latency,
        "mean_rag_off_s": round(
            sum(x["latency_s"] for x in latency if not x["enable_rag"]) / max(1, sum(1 for x in latency if not x["enable_rag"])),
            4,
        ),
        "mean_rag_on_s": round(
            sum(x["latency_s"] for x in latency if x["enable_rag"]) / max(1, sum(1 for x in latency if x["enable_rag"])),
            4,
        ),
        "mean_rag_on_skipped_retrieval_s": round(
            sum(x["latency_s"] for x in latency if x["enable_rag"] and x.get("skipped_retrieval"))
            / max(1, sum(1 for x in latency if x["enable_rag"] and x.get("skipped_retrieval"))),
            4,
        ),
    }
    (OUT / "LATENCY_COMPARISON.json").write_text(json.dumps(lat, indent=2), encoding="utf-8")
    print(json.dumps({"intent_match": results["intent_soft_match_rate"], "auto": results["metrics_automated"], "lat": lat, "tests": regression["passed"]}, indent=2))


if __name__ == "__main__":
    main()
