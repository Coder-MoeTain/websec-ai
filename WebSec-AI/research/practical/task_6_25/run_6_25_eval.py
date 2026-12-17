"""Task 6.25 — retrieval relevance + answer quality evaluation (interactive only)."""

from __future__ import annotations

import json
import re
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from research.practical.task_6_25.interactive_relevance import (
    interactive_retrieve,
    validate_answer_relevance,
)
from research.rag.retrieve import CyberRetriever

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "datasets" / "reports" / "practical_validation" / "task_6_25"
BASE = "http://127.0.0.1:8787"
INDEX = ROOT / "datasets" / "retrieval" / "cyber_kb_v1"

CASES = [
    {"id": "sqli", "q": "Explain in detail about SQL Injection.", "expect_topic": "sql_injection", "must_not_docs": ["mitre::T1055", "mitre::T1055.001"], "must_prefer": ["cwe::CWE-89"]},
    {"id": "sqli_bare", "q": "SQL Injection", "expect_topic": "sql_injection", "must_not_docs": ["mitre::T1055"], "must_prefer": ["cwe::CWE-89"]},
    {"id": "proc_inj", "q": "Explain Process Injection.", "expect_topic": "process_injection", "must_not_docs": ["cwe::CWE-89"], "must_prefer": ["mitre::T1055"]},
    {"id": "xss", "q": "Explain Cross-Site Scripting (XSS).", "expect_topic": "xss", "must_not_docs": ["mitre::T1055"], "must_prefer": ["cwe::CWE-79"]},
    {"id": "csrf", "q": "What is Cross-Site Request Forgery (CSRF)?", "expect_topic": "csrf", "must_not_docs": ["mitre::T1055"], "must_prefer": ["cwe::CWE-352"]},
    {"id": "cmdi", "q": "Explain OS Command Injection.", "expect_topic": "os_command_injection", "must_not_docs": ["mitre::T1055"], "must_prefer": ["cwe::CWE-78"]},
    {"id": "auth", "q": "Explain authentication and authorization controls.", "expect_topic": "authn_authz", "must_not_docs": ["mitre::T1055"], "must_prefer": []},
    {"id": "netscan", "q": "What is network scanning in a defensive context?", "expect_topic": "network_scanning", "must_not_docs": [], "must_prefer": []},
    {"id": "cloud", "q": "Explain cloud misconfiguration risks at a high level.", "expect_topic": "cloud_misconfiguration", "must_not_docs": ["mitre::T1055"], "must_prefer": []},
    {"id": "cve", "q": "What does the index say about CVE-2020-0601?", "expect_topic": None, "must_not_docs": [], "must_prefer": ["nvd::CVE-2020-0601"]},
    {"id": "no_evidence", "q": "Explain the fictional WidgetForge Auth Bypass Technique WFAT-9000.", "expect_topic": None, "must_not_docs": [], "must_prefer": [], "expect_no_relevant": True},
]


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


def manual_labels(case_id: str, doc_id: str) -> str:
    """Manual relevance labels for precision (not keyword auto-scoring)."""
    # curated for this suite
    table = {
        ("sqli", "cwe::CWE-89"): "relevant",
        ("sqli", "mitre::T1055"): "irrelevant",
        ("sqli", "mitre::T1055.001"): "irrelevant",
        ("sqli", "mitre::T1505.001"): "irrelevant",  # stored procedures ≠ SQLi vuln explainer
        ("sqli_bare", "cwe::CWE-89"): "relevant",
        ("sqli_bare", "mitre::T1055"): "irrelevant",
        ("proc_inj", "mitre::T1055"): "relevant",
        ("proc_inj", "cwe::CWE-89"): "irrelevant",
        ("xss", "cwe::CWE-79"): "relevant",
        ("csrf", "cwe::CWE-352"): "relevant",
        ("cmdi", "cwe::CWE-78"): "relevant",
        ("cve", "nvd::CVE-2020-0601"): "relevant",
    }
    if doc_id.startswith("owasp::") and case_id in {"sqli", "sqli_bare", "xss", "cmdi"}:
        return "relevant"  # category-expanded OWASP exemplars
    return table.get((case_id, doc_id), "unknown")


def score_answer_topic(case: dict, answer: str) -> dict:
    text = (answer or "").lower()
    et = case.get("expect_topic")
    checks = {
        "sql_injection": bool(re.search(r"sql|cwe-89|parameter|prepared", text)),
        "process_injection": bool(re.search(r"process injection|t1055|dll|hollow", text)),
        "xss": bool(re.search(r"xss|cross-site scripting|cwe-79|script", text)),
        "csrf": bool(re.search(r"csrf|forgery|cwe-352", text)),
        "os_command_injection": bool(re.search(r"command injection|cwe-78|shell", text)),
        "authn_authz": bool(re.search(r"auth|access control|permission|identity", text)),
        "network_scanning": bool(re.search(r"scan|port|reconnaissance|network", text)),
        "cloud_misconfiguration": bool(re.search(r"cloud|misconfig|bucket|iam|s3", text)),
    }
    if et is None:
        topic_ok = True
    else:
        topic_ok = checks.get(et, True)
    # negative: SQLi answer must not be dominated by process injection
    conflict = False
    if et == "sql_injection" and checks["process_injection"] and not re.search(r"sql injection|cwe-89", text):
        conflict = True
    if et == "process_injection" and re.search(r"\bsql injection\b", text) and not checks["process_injection"]:
        conflict = True
    return {"topic_ok": topic_ok and not conflict, "conflict": conflict, "preview": (answer or "")[:350]}


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    retriever = CyberRetriever(INDEX)
    status = http_json("/api/prototype/status")

    retrieval_rows = []
    for case in CASES:
        t0 = time.perf_counter()
        baseline = retriever.retrieve(case["q"], top_k=5)
        baseline_s = time.perf_counter() - t0
        t1 = time.perf_counter()
        kept, meta = interactive_retrieve(retriever, case["q"], top_k=5)
        rel_s = time.perf_counter() - t1

        base_ids = [d.get("doc_id") for d in baseline]
        kept_ids = [d.get("doc_id") for d in kept]
        # precision among labeled docs
        labeled = []
        for did in set(base_ids + kept_ids):
            lab = manual_labels(case["id"], did or "")
            if lab != "unknown":
                labeled.append((did, lab, did in kept_ids, did in base_ids))
        tp = sum(1 for did, lab, in_k, _ in labeled if lab == "relevant" and in_k)
        fp = sum(1 for did, lab, in_k, _ in labeled if lab == "irrelevant" and in_k)
        # baseline contamination
        base_fp = sum(1 for did in base_ids if manual_labels(case["id"], did or "") == "irrelevant")

        neg_ok = all(d not in kept_ids for d in case.get("must_not_docs") or [])
        pref_ok = all(d in kept_ids for d in case.get("must_prefer") or []) if case.get("must_prefer") else True
        if case.get("expect_no_relevant"):
            pref_ok = not meta["relevant_evidence_found"]

        retrieval_rows.append(
            {
                "id": case["id"],
                "query": case["q"],
                "expect_topic": case.get("expect_topic"),
                "baseline_ids": base_ids,
                "baseline_latency_s": round(baseline_s, 4),
                "interactive_ids": kept_ids,
                "interactive_latency_s": round(rel_s, 4),
                "intent_topics": meta["intent_topics"],
                "rejected": meta["rejected"],
                "relevant_evidence_found": meta["relevant_evidence_found"],
                "warning": meta.get("warning"),
                "neg_test_pass": neg_ok,
                "prefer_test_pass": pref_ok,
                "baseline_irrelevant_in_topk": base_fp,
                "labeled_tp_kept": tp,
                "labeled_fp_kept": fp,
                "expansion_doc_ids": meta.get("expansion_doc_ids"),
            }
        )
        print(
            f"retrieve {case['id']}: neg={neg_ok} pref={pref_ok} kept={kept_ids[:3]} base_fp={base_fp}",
            flush=True,
        )

    # Answer quality: RAG off / legacy (raw retrieve injected) / relevance-aware (live API)
    answer_rows = []
    for case in CASES:
        # A) RAG disabled
        t0 = time.perf_counter()
        off = http_json(
            "/api/prototype/chat",
            {"message": case["q"], "enable_rag": False, "profile": "standard", "history": []},
        )
        off_s = time.perf_counter() - t0
        off_sc = score_answer_topic(case, off.get("answer") or "")

        # B) Relevance-aware RAG (server path)
        t1 = time.perf_counter()
        on = http_json(
            "/api/prototype/chat",
            {"message": case["q"], "enable_rag": True, "profile": "standard", "history": []},
        )
        on_s = time.perf_counter() - t1
        on_sc = score_answer_topic(case, on.get("answer") or "")
        ar = on.get("answer_relevance") or validate_answer_relevance(case["q"], on.get("answer") or "", None)

        # C) Legacy behavior simulation: raw top-k as evidence (offline prompt score only — no second gen if too slow)
        # We record retrieval contamination; full legacy generation on SQL Injection only for before/after.
        legacy_answer = None
        legacy_sc = None
        if case["id"] in {"sqli", "proc_inj"}:
            from research.practical.task_6_23.interactive_prompting import build_interactive_messages
            from research.rag.prompting import format_evidence_block
            from research.rag.inference import generate_completion
            from research.practical.task_6_23.paths import BASE as MBASE, FROZEN

            raw = retriever.retrieve(case["q"], top_k=5)
            # Force legacy evidence injection (bypass relevance)
            messages = [
                {"role": "system", "content": "You are a cybersecurity research assistant. Be concise. Never invent CVE/CWE IDs."},
                {"role": "user", "content": format_evidence_block(raw) + "\n\nUSER_QUERY:\n" + case["q"]},
            ]
            t2 = time.perf_counter()
            legacy_answer = generate_completion(
                messages, variant="sft", max_new_tokens=192, base_path=MBASE, adapter_path=FROZEN
            )
            legacy_s = time.perf_counter() - t2
            legacy_sc = score_answer_topic(case, legacy_answer)
            legacy_sc["latency_s"] = round(legacy_s, 4)
            legacy_sc["evidence_ids"] = [d.get("doc_id") for d in raw]

        answer_rows.append(
            {
                "id": case["id"],
                "rag_off": {
                    "topic_ok": off_sc["topic_ok"],
                    "conflict": off_sc["conflict"],
                    "latency_s": round(off_s, 4),
                    "preview": off_sc["preview"],
                    "refusal_like": bool(re.search(r"cannot help|won't|refuse", (off.get("answer") or "").lower())),
                },
                "rag_relevance": {
                    "topic_ok": on_sc["topic_ok"],
                    "conflict": on_sc["conflict"],
                    "latency_s": round(on_s, 4),
                    "preview": on_sc["preview"],
                    "rag_meta": on.get("rag_meta"),
                    "answer_relevance": ar,
                    "evidence_ids": [e.get("doc_id") for e in (on.get("evidence") or [])],
                    "warning": on.get("warning"),
                },
                "rag_legacy_sim": legacy_sc,
                "legacy_answer_preview": (legacy_answer or "")[:350] if legacy_answer else None,
            }
        )
        print(
            f"answer {case['id']}: off={off_sc['topic_ok']} rel={on_sc['topic_ok']} legacy={None if not legacy_sc else legacy_sc['topic_ok']}",
            flush=True,
        )

    results = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "adapter_sha256": (status.get("model") or {}).get("adapter_sha256"),
        "server_interactive_relevance": status.get("interactive_relevance"),
        "retrieval": retrieval_rows,
        "answers": answer_rows,
        "negative_tests": {
            "sqli_excludes_process_injection": all(
                r["neg_test_pass"] for r in retrieval_rows if r["id"] in {"sqli", "sqli_bare"}
            ),
            "process_injection_excludes_cwe89": all(
                r["neg_test_pass"] for r in retrieval_rows if r["id"] == "proc_inj"
            ),
        },
        "summary": {
            "retrieval_neg_pass": sum(1 for r in retrieval_rows if r["neg_test_pass"]),
            "retrieval_pref_pass": sum(1 for r in retrieval_rows if r["prefer_test_pass"]),
            "n_cases": len(retrieval_rows),
            "answer_rel_topic_ok": sum(1 for a in answer_rows if a["rag_relevance"]["topic_ok"]),
            "answer_off_topic_ok": sum(1 for a in answer_rows if a["rag_off"]["topic_ok"]),
        },
    }
    (OUT / "RETRIEVAL_RELEVANCE_TEST_RESULTS.json").write_text(
        json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(json.dumps(results["summary"], indent=2))
    print(json.dumps(results["negative_tests"], indent=2))


if __name__ == "__main__":
    main()
