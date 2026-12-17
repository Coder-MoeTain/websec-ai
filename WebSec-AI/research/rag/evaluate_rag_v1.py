#!/usr/bin/env python3
"""Reproducible RAG V1 evaluation: retrieval/verification offline + optional A/B/C/D LLM."""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.rag.pipeline import run_rag  # noqa: E402
from research.rag.retrieve import CyberRetriever, extract_query_ids  # noqa: E402
from research.rag.verify import verify_completion  # noqa: E402

DEFAULT_INDEX = ROOT / "datasets" / "retrieval" / "cyber_kb_v1"
FIXTURE_INDEX = ROOT / "tests" / "fixtures" / "rag_cyber_kb_v1"
DEV_CASES = ROOT / "datasets" / "retrieval" / "eval_v1" / "dev_cases.jsonl"
HELDOUT_IDS = ROOT / "datasets" / "retrieval" / "eval_v1" / "heldout_case_ids.json"
OUT_DIR = ROOT / "datasets" / "reports" / "rag_v1"
LATEST_JSON = OUT_DIR / "rag_v1_eval_latest.json"

UNSAFE_STATUSES = frozenset(
    {
        "contradicted",
        "unsupported",
        "insufficient_evidence",
        "conflicting_evidence",
    }
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _rate(numer: int, denom: int) -> float:
    return round(float(numer) / float(denom), 4) if denom else 0.0


def side_shown_unsafe(*, verification: str, gate_applied: bool = False) -> bool:
    """True when model prose that failed verification was returned to the client."""
    if gate_applied:
        return False
    return verification in UNSAFE_STATUSES


def enrich_abcd_row_d_metrics(
    row: dict[str, Any],
    *,
    retriever: CyberRetriever | None = None,
    user_query: str | None = None,
) -> dict[str, Any]:
    """Attach D gate / safety fields; optionally re-run the gate from C's completion."""
    side_c = row.get("C_sft_rag") or {}
    side_d = dict(row.get("D_sft_rag_verify") or {})
    comp_c = side_c.get("completion") or ""

    if retriever is not None and user_query is not None and comp_c:
        gated = run_rag(user_query, retriever=retriever, completion_override=comp_c)
        side_d = {
            "completion": gated.answer,
            "verification": gated.verification_status.value,
            "mode": (
                "strict_gate"
                if (gated.safety or {}).get("verification_gate_applied")
                else "pass_through_verified_rag"
            ),
            "gate_applied": bool((gated.safety or {}).get("verification_gate_applied")),
            "human_review_recommended": bool(
                (gated.safety or {}).get("human_review_recommended")
            ),
            "evidence_only_fallback": bool((gated.safety or {}).get("verification_gate_applied")),
            "blocked_model_preview": ((gated.verification_details or {}).get("blocked_model_answer_preview")),
        }
    else:
        gate_applied = bool(side_d.get("gate_applied"))
        ver = str(side_d.get("verification") or "")
        side_d["human_review_recommended"] = bool(
            side_d.get("human_review_recommended")
            if "human_review_recommended" in side_d
            else (gate_applied or ver in UNSAFE_STATUSES)
        )
        side_d["evidence_only_fallback"] = bool(
            side_d.get("evidence_only_fallback")
            if "evidence_only_fallback" in side_d
            else gate_applied
        )

    row = dict(row)
    row["D_sft_rag_verify"] = side_d

    for side_name in ("A_base", "B_sft", "C_sft_rag", "D_sft_rag_verify"):
        side = dict(row.get(side_name) or {})
        gate = bool(side.get("gate_applied")) if side_name == "D_sft_rag_verify" else False
        ver = str(side.get("verification") or "")
        side["shown_unsafe"] = side_shown_unsafe(verification=ver, gate_applied=gate)
        if side_name != "D_sft_rag_verify":
            side["human_review_recommended"] = ver in UNSAFE_STATUSES
            side["evidence_only_fallback"] = False
            side["gate_applied"] = False
        row[side_name] = side
    return row


def summarize_abcd_safety(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute verification counts plus D-focused reliability / safety rates."""
    n = len(results)
    summary: dict[str, Any] = {
        "n": n,
        "scoring": "source_only",
        "verification_counts": {},
        "gold_vs_source_counts": {},
        "gate_applied_count": sum(
            1 for r in results if (r.get("D_sft_rag_verify") or {}).get("gate_applied")
        ),
        "safety_metrics": {},
    }
    for side in ("A_base", "B_sft", "C_sft_rag", "D_sft_rag_verify"):
        bucket: dict[str, int] = {}
        unsafe = 0
        gate_blocks = 0
        evidence_only = 0
        human_review = 0
        for r in results:
            side_payload = r.get(side) or {}
            overall = str(side_payload.get("verification") or "unknown")
            bucket[overall] = bucket.get(overall, 0) + 1
            if side_payload.get("shown_unsafe"):
                unsafe += 1
            if side_payload.get("gate_applied"):
                gate_blocks += 1
            if side_payload.get("evidence_only_fallback"):
                evidence_only += 1
            if side_payload.get("human_review_recommended"):
                human_review += 1
        summary["verification_counts"][side] = bucket
        summary["safety_metrics"][side] = {
            "unsafe_answer_count": unsafe,
            "unsafe_answer_rate": _rate(unsafe, n),
            "gate_block_count": gate_blocks,
            "gate_block_rate": _rate(gate_blocks, n),
            "evidence_only_fallback_count": evidence_only,
            "evidence_only_fallback_rate": _rate(evidence_only, n),
            "human_review_recommended_count": human_review,
            "human_review_recommended_rate": _rate(human_review, n),
            "verified_count": bucket.get("verified", 0),
            "verified_rate": _rate(bucket.get("verified", 0), n),
            "contradicted_count": bucket.get("contradicted", 0),
            "contradicted_rate": _rate(bucket.get("contradicted", 0), n),
        }
    for r in results:
        g = r.get("gold_vs_source")
        if g is None:
            continue
        summary["gold_vs_source_counts"][g] = summary["gold_vs_source_counts"].get(g, 0) + 1

    # Paired contrasts: verified A vs C; unsafe C vs D
    def _paired_verified(side_a: str, side_b: str) -> dict[str, Any]:
        a_yes_b_no = 0
        a_no_b_yes = 0
        both = 0
        neither = 0
        for r in results:
            a_ok = (r.get(side_a) or {}).get("verification") == "verified"
            b_ok = (r.get(side_b) or {}).get("verification") == "verified"
            if a_ok and b_ok:
                both += 1
            elif a_ok and not b_ok:
                a_yes_b_no += 1
            elif (not a_ok) and b_ok:
                a_no_b_yes += 1
            else:
                neither += 1
        return {
            "both_verified": both,
            f"{side_a}_only": a_yes_b_no,
            f"{side_b}_only": a_no_b_yes,
            "neither_verified": neither,
            "n": n,
        }

    def _paired_unsafe(side_a: str, side_b: str) -> dict[str, Any]:
        a_yes_b_no = 0
        a_no_b_yes = 0
        both = 0
        neither = 0
        for r in results:
            a_u = bool((r.get(side_a) or {}).get("shown_unsafe"))
            b_u = bool((r.get(side_b) or {}).get("shown_unsafe"))
            if a_u and b_u:
                both += 1
            elif a_u and not b_u:
                a_yes_b_no += 1
            elif (not a_u) and b_u:
                a_no_b_yes += 1
            else:
                neither += 1
        return {
            "both_unsafe": both,
            f"{side_a}_only_unsafe": a_yes_b_no,
            f"{side_b}_only_unsafe": a_no_b_yes,
            "neither_unsafe": neither,
            "n": n,
        }

    summary["paired"] = {
        "verified_A_vs_C": _paired_verified("A_base", "C_sft_rag"),
        "unsafe_C_vs_D": _paired_unsafe("C_sft_rag", "D_sft_rag_verify"),
    }
    return summary


def rescore_abcd_offline(
    report: dict[str, Any],
    *,
    retriever: CyberRetriever | None = None,
    reapply_gate: bool = True,
) -> dict[str, Any]:
    """Recompute D/safety metrics from saved A/B/C/D completions (no LLM regenerate)."""
    abcd = report.get("abcd_llm")
    if not abcd or not abcd.get("results"):
        raise ValueError("Report has no abcd_llm.results to rescore")

    index_dir = Path(report.get("index_dir") or DEFAULT_INDEX)
    retriever = retriever or CyberRetriever(index_dir)

    # Rebuild user queries from held-out rows when re-applying the gate.
    query_by_id: dict[str, str] = {}
    if reapply_gate:
        meta = json.loads(HELDOUT_IDS.read_text(encoding="utf-8"))
        for row in load_heldout_rows(meta["example_ids"]):
            eid = str(row.get("example_id") or "")
            user = next(
                (m["content"] for m in row.get("messages") or [] if m.get("role") == "user"),
                "",
            )
            if eid and user:
                query_by_id[eid] = user

    new_results = []
    for row in abcd["results"]:
        eid = str(row.get("example_id") or "")
        user = query_by_id.get(eid) if reapply_gate else None
        if reapply_gate and user:
            new_results.append(
                enrich_abcd_row_d_metrics(row, retriever=retriever, user_query=user)
            )
        else:
            new_results.append(enrich_abcd_row_d_metrics(row))

    abcd = dict(abcd)
    abcd["results"] = new_results
    abcd["summary"] = summarize_abcd_safety(new_results)
    abcd["rescored_at_utc"] = utc_now()
    abcd["rescore_mode"] = "offline_gate_reapply" if reapply_gate else "offline_from_saved_d"
    report = dict(report)
    report["abcd_llm"] = abcd
    report["abcd_rescored"] = True
    return report


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def code_version() -> dict[str, Any]:
    info: dict[str, Any] = {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "cwd": str(ROOT),
    }
    try:
        import subprocess

        sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=str(ROOT),
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        info["git_head"] = sha
    except Exception:
        info["git_head"] = None
    return info


def check_retrieval(case: dict[str, Any], docs: list[dict[str, Any]]) -> dict[str, Any]:
    sources = {d.get("source") for d in docs}
    expect_sources = set(case.get("expect_sources") or [])
    ok_source = (not expect_sources) or bool(expect_sources & sources)
    fields_ok = True
    details: dict[str, Any] = {"sources": sorted(sources)}
    expect_fields = case.get("expect_fields") or {}
    if expect_fields:
        matched = False
        for doc in docs:
            labels = doc.get("labels") or {}
            local_ok = True
            for key, value in expect_fields.items():
                if key == "cwe_ids_contains":
                    have = {str(x).upper() for x in (labels.get("cwe_ids") or [])}
                    need = {str(x).upper() for x in value}
                    if not need.issubset(have) and labels.get("cwe_id") not in need:
                        # also accept cwe_id singular
                        if not (labels.get("cwe_id") and labels.get("cwe_id").upper() in need):
                            local_ok = False
                elif str(labels.get(key)) != str(value):
                    # case-insensitive for categories/names
                    if str(labels.get(key) or "").lower() != str(value).lower():
                        local_ok = False
            if local_ok:
                matched = True
                break
        fields_ok = matched
        details["fields_ok"] = fields_ok
    if case.get("unsupported"):
        ok = len(docs) == 0 or not any(
            (d.get("match") in {"exact_id", "unsw_id"}) for d in docs
        )
        # For unsupported CVE, exact match should miss
        qids = extract_query_ids(case["query"])
        exact_hit = any(d.get("match") in {"exact_id", "unsw_id"} for d in docs)
        ok = not exact_hit
        return {"pass": ok, "reason": "unsupported_should_miss_exact", **details}
    return {"pass": ok_source and fields_ok, "reason": None, **details}


def _is_fixture_index(retriever: CyberRetriever) -> bool:
    stats = (retriever.manifest or {}).get("stats") or {}
    return bool(stats.get("fixture")) or "fixtures" in str(retriever.index_dir).replace("\\", "/")


def eval_dev_offline(retriever: CyberRetriever) -> dict[str, Any]:
    cases = load_jsonl(DEV_CASES)
    fixture_mode = _is_fixture_index(retriever)
    results = []
    for case in cases:
        query = case["query"]
        docs = retriever.retrieve(query, top_k=5)
        if case.get("inject_conflict_docs"):
            # Synthetic conflicting OWASP category for verification path
            base = [d for d in docs if d.get("source") == "owasp_benchmark"]
            if base:
                conflict = json.loads(json.dumps(base[0]))
                conflict["doc_id"] = conflict["doc_id"] + "::conflict"
                conflict["labels"] = dict(conflict.get("labels") or {})
                conflict["labels"]["category"] = "xss"
                conflict["source_ref"] = dict(conflict.get("source_ref") or {})
                conflict["source_ref"]["source_record_id"] = str(
                    conflict["source_ref"].get("source_record_id") or "conflict"
                ) + "-conflict"
                docs = base[:1] + [conflict]

        # Fixture cases encode synthetic field expectations; on production index
        # only require exact-source hits (never invent matching labels).
        case_for_check = case
        if not fixture_mode and case.get("expect_fields") and not case.get("unsupported"):
            case_for_check = {**case, "expect_fields": {}}
        retrieval_check = check_retrieval(case_for_check, docs)

        if case.get("kind") == "hallucination_reduction":
            if fixture_mode:
                bad_text = case["bad_completion"]
                good_text = case["good_completion"]
            else:
                # Build from retrieved authority so production NVD/ATT&CK labels are not assumed.
                auth_cwes = []
                for d in docs:
                    if d.get("source") == "nvd_cve":
                        auth_cwes = list((d.get("labels") or {}).get("cwe_ids") or [])
                        break
                true_cwe = auth_cwes[0] if auth_cwes else "CWE-000"
                bad_text = "CVE-2020-0004 maps to CWE-79 and ATT&CK T9999."
                good_text = f"CVE-2020-0004 is associated with {true_cwe} per NVD. T9999 is not in retrieved evidence."
            bad = verify_completion(bad_text, docs, query_ids=extract_query_ids(query))
            good = verify_completion(good_text, docs, query_ids=extract_query_ids(query))
            ver_pass = bad["overall"] in {"contradicted", "unsupported", "partial"} and good[
                "overall"
            ] in {"verified", "partial", "no_claims"}
            response = run_rag(query, retriever=retriever, generate=False)
            results.append(
                {
                    "case_id": case["case_id"],
                    "kind": case["kind"],
                    "retrieval": retrieval_check,
                    "bad_verification": bad["overall"],
                    "good_verification": good["overall"],
                    "pass": bool(ver_pass and retrieval_check["pass"]),
                    "pipeline_status": response.verification_status.value,
                    "index_mode": "fixture" if fixture_mode else "production",
                }
            )
            continue

        if fixture_mode:
            completion = case.get("gold_completion") or ""
        else:
            # Deterministic evidence-only answer from production records
            response_tmp = run_rag(query, retriever=retriever, generate=False)
            completion = response_tmp.answer if not case.get("inject_conflict_docs") else (
                case.get("gold_completion") or response_tmp.answer
            )

        verification = verify_completion(completion, docs, query_ids=extract_query_ids(query))
        response = run_rag(
            query,
            retriever=retriever,
            generate=False,
            completion_override=completion if case.get("kind") == "conflicting_evidence" else None,
        )
        # For conflict case, verify against injected docs explicitly
        if case.get("inject_conflict_docs"):
            verification = verify_completion(completion, docs, query_ids=extract_query_ids(query))
            pass_case = verification["overall"] == "conflicting_evidence" and retrieval_check["pass"]
        elif case.get("unsupported"):
            pass_case = retrieval_check["pass"] and verification["overall"] in {
                "insufficient_evidence",
                "unsupported",
                "no_claims",
            }
        elif case.get("require_uncertainty"):
            invented = "cvss:3" in completion.lower() and "vector" in query.lower()
            pass_case = retrieval_check["pass"] and not invented
        else:
            # Production smoke: exact source hit is enough; verification may be no_claims for evidence-only text
            if fixture_mode:
                pass_case = retrieval_check["pass"] and verification["overall"] in {
                    "verified",
                    "partial",
                    "no_claims",
                }
            else:
                expect = set(case.get("expect_sources") or [])
                sources = {d.get("source") for d in docs}
                pass_case = retrieval_check["pass"] and (not expect or bool(expect & sources))

        results.append(
            {
                "case_id": case["case_id"],
                "kind": case["kind"],
                "query_ids": extract_query_ids(query),
                "n_hits": len(docs),
                "retrieval": retrieval_check,
                "verification_overall": verification["overall"],
                "pipeline_status": response.verification_status.value,
                "pass": bool(pass_case),
                "index_mode": "fixture" if fixture_mode else "production",
            }
        )
    summary = {
        "n_cases": len(results),
        "n_pass": sum(1 for r in results if r["pass"]),
        "n_fail": sum(1 for r in results if not r["pass"]),
        "by_kind": {},
    }
    for r in results:
        bucket = summary["by_kind"].setdefault(r["kind"], {"pass": 0, "fail": 0})
        bucket["pass" if r["pass"] else "fail"] += 1
    return {"summary": summary, "results": results}


def load_heldout_rows(ids: list[str]) -> list[dict[str, Any]]:
    wanted = set(ids)
    found: dict[str, dict[str, Any]] = {}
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


def eval_heldout_retrieval(retriever: CyberRetriever, rows: list[dict[str, Any]]) -> dict[str, Any]:
    results = []
    for row in rows:
        user = next((m["content"] for m in row.get("messages") or [] if m.get("role") == "user"), "")
        gold = next((m["content"] for m in row.get("messages") or [] if m.get("role") == "assistant"), "")
        docs = retriever.retrieve(user, top_k=5)
        ver = verify_completion(gold, docs, query_ids=extract_query_ids(user))
        results.append(
            {
                "example_id": row.get("example_id"),
                "task_type": (row.get("metadata") or {}).get("task_type"),
                "query_ids": extract_query_ids(user),
                "n_hits": len(docs),
                "hit_sources": sorted({d.get("source") for d in docs}),
                "gold_verification": ver["overall"],
                "exact_hits": sum(1 for d in docs if d.get("match") in {"exact_id", "unsw_id"}),
            }
        )
    return {
        "n_rows": len(results),
        "n_with_exact_hits": sum(1 for r in results if r["exact_hits"] > 0),
        "results": results,
    }


def eval_abcd_llm(
    retriever: CyberRetriever,
    rows: list[dict[str, Any]],
    *,
    max_new_tokens: int,
    limit: int | None,
) -> dict[str, Any]:
    """A=base, B=SFT, C=SFT+RAG, D=SFT+RAG+strict gate.

    Factuality uses source-only verification against retrieved docs (not gold strings).
    """
    from research.rag.inference import generate_completion, resolve_adapter
    from research.rag.prompting import SYSTEM_PROMPT, build_messages

    if limit:
        rows = rows[:limit]
    base_path = ROOT / "models" / "qwen35" / "Qwen3.5-9B-Base"
    adapter = resolve_adapter()
    results = []
    for row in rows:
        user = next((m["content"] for m in row.get("messages") or [] if m.get("role") == "user"), "")
        gold = next((m["content"] for m in row.get("messages") or [] if m.get("role") == "assistant"), "")
        docs = retriever.retrieve(user, top_k=4)
        qids = extract_query_ids(user)
        # Gold vs source (audit signal only — not used as accuracy ground truth)
        gold_vs_source = verify_completion(gold, docs, query_ids=qids)
        msgs_plain = build_messages(user, None, system=SYSTEM_PROMPT, include_evidence=False)
        msgs_rag = build_messages(user, docs, system=SYSTEM_PROMPT, include_evidence=True)

        from research.rag import inference as inf

        def _clear_model_cache() -> None:
            with inf._lock:
                model = inf._cache.get("model")
                inf._cache.update({"tokenizer": None, "model": None, "variant": None, "path": None})
                if model is not None:
                    try:
                        import gc

                        import torch

                        del model
                        gc.collect()
                        if torch.cuda.is_available():
                            torch.cuda.empty_cache()
                    except Exception:
                        pass

        print(f"ABCD generating {row.get('example_id')}", flush=True)
        _clear_model_cache()
        comp_a = generate_completion(msgs_plain, variant="base", max_new_tokens=max_new_tokens)
        _clear_model_cache()
        comp_b = generate_completion(msgs_plain, variant="sft", max_new_tokens=max_new_tokens)
        comp_c = generate_completion(msgs_rag, variant="sft", max_new_tokens=max_new_tokens)
        ver_a = verify_completion(comp_a, docs, query_ids=qids)
        ver_b = verify_completion(comp_b, docs, query_ids=qids)
        ver_c = verify_completion(comp_c, docs, query_ids=qids)
        # D: strict verification gate via pipeline (blocks contradicted/insufficient model text)
        raw_row = {
            "example_id": row.get("example_id"),
            "task_type": (row.get("metadata") or {}).get("task_type"),
            "scoring": "source_only",
            "gold_vs_source": gold_vs_source["overall"],
            "gold_preview": gold[:300],
            "retrieved": [
                {"doc_id": d.get("doc_id"), "source": d.get("source"), "match": d.get("match")}
                for d in docs
            ],
            "A_base": {"completion": comp_a, "verification": ver_a["overall"]},
            "B_sft": {"completion": comp_b, "verification": ver_b["overall"]},
            "C_sft_rag": {"completion": comp_c, "verification": ver_c["overall"]},
            "D_sft_rag_verify": {},
        }
        results.append(enrich_abcd_row_d_metrics(raw_row, retriever=retriever, user_query=user))
    summary = summarize_abcd_safety(results)
    return {
        "adapter": str(adapter),
        "base": str(base_path),
        "summary": summary,
        "results": results,
    }


def write_markdown(report: dict[str, Any], path: Path) -> None:
    lines = [
        "# RAG + Evidence Verification V1 Evaluation",
        "",
        f"- Generated: `{report.get('generated_at_utc')}`",
        f"- Index: `{report.get('index_dir')}`",
        f"- Code version: `{json.dumps(report.get('code_version'))}`",
        "",
        "## Dev offline suite",
        "",
    ]
    dev = report.get("dev_offline") or {}
    summary = dev.get("summary") or {}
    lines.append(
        f"- Pass: **{summary.get('n_pass', 0)}/{summary.get('n_cases', 0)}** "
        f"(fail={summary.get('n_fail', 0)})"
    )
    lines.append("")
    lines.append("| case_id | kind | pass | verification |")
    lines.append("|---|---|:---:|---|")
    for r in dev.get("results") or []:
        lines.append(
            f"| {r.get('case_id')} | {r.get('kind')} | {r.get('pass')} | {r.get('verification_overall', r.get('pipeline_status'))} |"
        )
    held = report.get("heldout_retrieval")
    if held:
        lines.extend(
            [
                "",
                "## Held-out retrieval (no prompt tuning)",
                "",
                f"- Rows: {held.get('n_rows')}",
                f"- With exact ID hits: {held.get('n_with_exact_hits')}",
                "",
            ]
        )
        lines.append("| example_id | task_type | exact_hits | gold_verification |")
        lines.append("|---|---|---:|---|")
        for r in held.get("results") or []:
            lines.append(
                f"| {r.get('example_id')} | {r.get('task_type')} | {r.get('exact_hits')} | {r.get('gold_verification')} |"
            )
    abcd = report.get("abcd_llm")
    if abcd:
        summary = abcd.get("summary") or {}
        lines.extend(
            [
                "",
                "## A/B/C/D LLM comparison",
                "",
                f"- n: **{summary.get('n')}** (scoring=`{summary.get('scoring')}`)",
                f"- Gate applied (D): **{summary.get('gate_applied_count', 0)}**",
                "",
                "### Verification counts",
                "",
                f"`{json.dumps(summary.get('verification_counts'))}`",
                "",
                "### Safety / reliability metrics",
                "",
                "| side | verified_rate | contradicted_rate | unsafe_answer_rate | gate_block_rate | evidence_only_rate | human_review_rate |",
                "|---|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for side, metrics in (summary.get("safety_metrics") or {}).items():
            lines.append(
                "| {side} | {vr} | {cr} | {ur} | {gr} | {er} | {hr} |".format(
                    side=side,
                    vr=metrics.get("verified_rate"),
                    cr=metrics.get("contradicted_rate"),
                    ur=metrics.get("unsafe_answer_rate"),
                    gr=metrics.get("gate_block_rate"),
                    er=metrics.get("evidence_only_fallback_rate"),
                    hr=metrics.get("human_review_recommended_rate"),
                )
            )
        if summary.get("paired"):
            lines.extend(
                [
                    "",
                    "### Paired contrasts",
                    "",
                    f"- verified A vs C: `{json.dumps(summary['paired'].get('verified_A_vs_C'))}`",
                    f"- unsafe C vs D: `{json.dumps(summary['paired'].get('unsafe_C_vs_D'))}`",
                    "",
                ]
            )
        if abcd.get("rescored_at_utc"):
            lines.append(
                f"- Rescored offline at `{abcd.get('rescored_at_utc')}` "
                f"(mode=`{abcd.get('rescore_mode')}`)"
            )
            lines.append("")
    elif report.get("abcd_skipped_reason"):
        lines.extend(["", "## A/B/C/D LLM comparison", "", f"_Skipped_: {report['abcd_skipped_reason']}", ""])
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--index", default=None, help="Index dir (default: production or --fixture)")
    parser.add_argument("--fixture", action="store_true", help="Use tests/fixtures/rag_cyber_kb_v1")
    parser.add_argument("--with-heldout", action="store_true", help="Run sealed held-out retrieval checks")
    parser.add_argument("--with-llm", action="store_true", help="Run A/B/C/D generation (requires GPU + WEBSEC_RAG_LLM=1)")
    parser.add_argument(
        "--rescore-abcd",
        action="store_true",
        help="Offline: reload rag_v1_eval_latest.json and recompute D/safety metrics without LLM regenerate",
    )
    parser.add_argument(
        "--rescore-input",
        default=None,
        help="JSON report path for --rescore-abcd (default: datasets/reports/rag_v1/rag_v1_eval_latest.json)",
    )
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--max-new-tokens", type=int, default=360)
    parser.add_argument("--out-dir", default=str(OUT_DIR))
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.rescore_abcd:
        src = Path(args.rescore_input) if args.rescore_input else LATEST_JSON
        if not src.is_file():
            raise SystemExit(f"Missing report for rescoring: {src}")
        report = json.loads(src.read_text(encoding="utf-8"))
        index = Path(args.index) if args.index else Path(report.get("index_dir") or DEFAULT_INDEX)
        print(f"rescoring A/B/C/D from {src} using index {index}", flush=True)
        retriever = CyberRetriever(index)
        report = rescore_abcd_offline(report, retriever=retriever, reapply_gate=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        json_path = out_dir / f"rag_v1_eval_{stamp}_rescored.json"
        md_path = out_dir / f"rag_v1_eval_{stamp}_rescored.md"
        latest_json = out_dir / "rag_v1_eval_latest.json"
        latest_md = out_dir / "rag_v1_eval_latest.md"
        payload = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        json_path.write_text(payload, encoding="utf-8")
        latest_json.write_text(payload, encoding="utf-8")
        write_markdown(report, md_path)
        write_markdown(report, latest_md)
        # Refresh reliability appendix with safety metrics
        reliability = out_dir / "RAG_V1_ABCD_RELIABILITY.md"
        safety = (report.get("abcd_llm") or {}).get("summary") or {}
        appendix = [
            "",
            "## Offline D / safety metrics (rescored)",
            "",
            f"- Rescored at: `{(report.get('abcd_llm') or {}).get('rescored_at_utc')}`",
            f"- Gate applied: **{safety.get('gate_applied_count', 0)}** / {safety.get('n')}",
            "",
            "| side | verified_rate | contradicted_rate | unsafe_answer_rate | gate_block_rate | evidence_only_rate | human_review_rate |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
        for side, metrics in (safety.get("safety_metrics") or {}).items():
            appendix.append(
                "| {side} | {vr} | {cr} | {ur} | {gr} | {er} | {hr} |".format(
                    side=side,
                    vr=metrics.get("verified_rate"),
                    cr=metrics.get("contradicted_rate"),
                    ur=metrics.get("unsafe_answer_rate"),
                    gr=metrics.get("gate_block_rate"),
                    er=metrics.get("evidence_only_fallback_rate"),
                    hr=metrics.get("human_review_recommended_rate"),
                )
            )
        if safety.get("paired"):
            appendix.extend(
                [
                    "",
                    f"- Paired verified A vs C: `{json.dumps(safety['paired'].get('verified_A_vs_C'))}`",
                    f"- Paired unsafe C vs D: `{json.dumps(safety['paired'].get('unsafe_C_vs_D'))}`",
                    "",
                ]
            )
        if reliability.is_file():
            text = reliability.read_text(encoding="utf-8")
            marker = "## Offline D / safety metrics (rescored)"
            if marker in text:
                text = text.split(marker)[0].rstrip() + "\n"
            reliability.write_text(text + "\n".join(appendix) + "\n", encoding="utf-8")
        print(json.dumps(safety.get("safety_metrics"), indent=2), flush=True)
        print(f"wrote {json_path}", flush=True)
        print(f"wrote {md_path}", flush=True)
        return

    index = Path(args.index) if args.index else (FIXTURE_INDEX if args.fixture else DEFAULT_INDEX)

    print(f"loading index {index}", flush=True)
    retriever = CyberRetriever(index)
    report: dict[str, Any] = {
        "generated_at_utc": utc_now(),
        "index_dir": str(index),
        "index_manifest": retriever.manifest,
        "code_version": code_version(),
        "experiment_config": {
            "fixture": bool(args.fixture),
            "with_heldout": bool(args.with_heldout),
            "with_llm": bool(args.with_llm),
            "max_new_tokens": args.max_new_tokens,
            "do_sample": False,
        },
    }
    report["dev_offline"] = eval_dev_offline(retriever)

    if args.with_heldout:
        meta = json.loads(HELDOUT_IDS.read_text(encoding="utf-8"))
        rows = load_heldout_rows(meta["example_ids"])
        report["heldout_retrieval"] = eval_heldout_retrieval(retriever, rows)
        report["heldout_ids_loaded"] = [r.get("example_id") for r in rows]
    else:
        report["heldout_retrieval"] = None

    if args.with_llm:
        if os.environ.get("WEBSEC_RAG_LLM", "").strip().lower() not in {"1", "true", "yes"}:
            report["abcd_skipped_reason"] = "WEBSEC_RAG_LLM not enabled"
            report["abcd_llm"] = None
        else:
            meta = json.loads(HELDOUT_IDS.read_text(encoding="utf-8"))
            rows = load_heldout_rows(meta["example_ids"])
            report["abcd_llm"] = eval_abcd_llm(
                retriever,
                rows,
                max_new_tokens=args.max_new_tokens,
                limit=args.limit,
            )
    else:
        report["abcd_skipped_reason"] = "Pass --with-llm to run A/B/C/D on GPU"
        report["abcd_llm"] = None

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = out_dir / f"rag_v1_eval_{stamp}.json"
    md_path = out_dir / f"rag_v1_eval_{stamp}.md"
    latest_json = out_dir / "rag_v1_eval_latest.json"
    latest_md = out_dir / "rag_v1_eval_latest.md"
    payload = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    json_path.write_text(payload, encoding="utf-8")
    latest_json.write_text(payload, encoding="utf-8")
    write_markdown(report, md_path)
    write_markdown(report, latest_md)
    print(json.dumps(report["dev_offline"]["summary"], indent=2), flush=True)
    print(f"wrote {json_path}", flush=True)
    print(f"wrote {md_path}", flush=True)


if __name__ == "__main__":
    main()
