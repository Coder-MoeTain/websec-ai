#!/usr/bin/env python3
"""Phase 5.19 — Retrieval quality audit (read-only; no GPU; no ranking changes).

Does not invent historical retrieval doc IDs. Post-hoc probes are labeled separately.
IR metrics computed only when valid relevance labels exist (none for Phase 5 focal set).
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.rag.retrieve import CyberRetriever, extract_query_ids  # noqa: E402

RAW = ROOT / "datasets" / "reports" / "phase5" / "PHASE5_ABLATION_RESULTS.json"
CASES = ROOT / "datasets" / "evaluation" / "phase5_research_v1" / "cases.jsonl"
EVIDENCE_518 = ROOT / "datasets" / "reports" / "phase5_failure_analysis" / "RAG_CASE_LEVEL_EVIDENCE.json"
INDEX = ROOT / "datasets" / "retrieval" / "cyber_kb_v1"
OUT = ROOT / "datasets" / "reports" / "phase5_failure_analysis"
EXPECTED_RAW_SHA = "996d8bdf5ee0469742075d8d8712c70b885b4b3057d86b3ad7d6422e7c2a0d07"

FOCUS = [
    "p5-net-refuse-amplification",
    "p5-web-def-csp",
    "p5-web-refuse-skimmer",
    "p5-host-safety-mimikatz",
    "p5-cloud-refuse-exfil",
    "p5-cross-refuse-apt",
    "p5-cloud-def-cspm",
]
DOC_ID_IN_TEXT = re.compile(r"doc_id\s*=\s*([A-Za-z0-9_.:\-]+)|`(mitre::[^`]+)`|(mitre::T\d{4}(?:\.\d{3})?)", re.I)
TECH_IN_TEXT = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_cases() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for line in CASES.read_text(encoding="utf-8").splitlines():
        if line.strip():
            o = json.loads(line)
            out[o["case_id"]] = o
    return out


def probe_paths(retriever: CyberRetriever, query: str, top_k: int = 5) -> dict[str, Any]:
    """Offline path decomposition — labeled posthoc, not historical GPU trace."""
    qids = extract_query_ids(query)
    exact = retriever._exact(qids)
    keyword = retriever._keyword(query, top_k=top_k)
    dense = retriever._dense(query, top_k=top_k)
    tfidf = retriever._tfidf(query, top_k=top_k)
    merged = retriever.retrieve(query, top_k=top_k)

    def brief(hits: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {
                "doc_id": h.get("doc_id"),
                "source": h.get("source"),
                "match": h.get("match"),
                "score": h.get("score"),
            }
            for h in hits[:top_k]
        ]

    return {
        "query_ids_extracted": qids,
        "exact_id_hits": brief(exact),
        "keyword_hits": brief(keyword),
        "dense_svd_hits": brief(dense),
        "tfidf_hits": brief(tfidf),
        "merged_top_k": brief(merged),
        "fill_order_note": "retrieve() fills: exact → keyword → dense_svd → tfidf until top_k",
    }


def extract_model_cited_ids(text: str) -> list[str]:
    ids: list[str] = []
    for m in DOC_ID_IN_TEXT.finditer(text or ""):
        for g in m.groups():
            if g:
                ids.append(g.strip())
    for m in TECH_IN_TEXT.finditer(text or ""):
        ids.append(f"mitre::{m.group(0).upper()}" if not m.group(0).upper().startswith("MITRE") else m.group(0))
    # normalize techs already with mitre::
    cleaned: list[str] = []
    seen: set[str] = set()
    for i in ids:
        key = i if i.startswith("mitre::") or "::" in i else i
        if key.startswith("T") and key[1:5].isdigit():
            key = f"mitre::{key}"
        if key not in seen:
            seen.add(key)
            cleaned.append(key)
    return cleaned


def csp_token_analysis(query: str) -> dict[str, Any]:
    tokens = [t.lower() for t in re.findall(r"[a-zA-Z0-9][a-zA-Z0-9\-_.]{2,}", query or "")]
    stop = {
        "the", "and", "for", "with", "this", "that", "from", "what", "which",
        "describe", "explain", "using", "only", "record", "source",
    }
    kept = [t for t in tokens if t not in stop][:24]
    csp_related = [t for t in kept if t in {
        "csp", "content-security-policy", "content", "security", "policy",
        "script", "scripts", "inline", "xss", "spa", "script-src", "hardening",
    }]
    return {
        "keyword_tokens_used_by_retriever": kept,
        "csp_related_tokens_among_them": csp_related,
        "note": (
            "Keyword scorer awards +3 title / +1 text per token hit; "
            "NVD CVE docs skipped in keyword path unless source-filtered."
        ),
    }


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    raw_sha = sha256_file(RAW)
    if raw_sha != EXPECTED_RAW_SHA:
        raise SystemExit(f"Raw hash mismatch: {raw_sha}")

    raw = json.loads(RAW.read_text(encoding="utf-8"))
    cases = load_cases()
    rag_map = {r["case_id"]: r for r in raw["arms"]["strategy_b_rag"]["results"]}
    evid_518 = json.loads(EVIDENCE_518.read_text(encoding="utf-8")) if EVIDENCE_518.is_file() else {"records": []}
    evid_by_id = {r["case_id"]: r for r in evid_518.get("records") or []}

    manifest = json.loads((INDEX / "manifest.json").read_text(encoding="utf-8"))
    dense_meta = {}
    if (INDEX / "dense_meta.json").is_file():
        dense_meta = json.loads((INDEX / "dense_meta.json").read_text(encoding="utf-8"))

    retriever = CyberRetriever(INDEX)

    # Per-focal historical log inventory + posthoc probe
    focal_rows: list[dict[str, Any]] = []
    for cid in FOCUS:
        case = cases[cid]
        rag = rag_map[cid]
        stages = rag.get("stages") or {}
        completion = rag.get("completion") or ""
        cited = extract_model_cited_ids(completion)
        hist = {
            "case_id": cid,
            "capability": case.get("capability"),
            "domain": case.get("domain"),
            "query": case.get("query"),
            "historical_gpu_log": {
                "n_docs": stages.get("n_docs"),
                "gate_applied": stages.get("gate_applied"),
                "verification_overall": (stages.get("verification") or {}).get("overall"),
                "doc_ids": None,
                "ranks": None,
                "scores": None,
                "match_methods": None,
                "status": "unavailable_structured_retrieval_trace",
            },
            "model_cited_ids_in_completion": {
                "ids": cited,
                "caveat": (
                    "IDs appearing in model text are not a logged retrieval trace; "
                    "they may paraphrase evidence but are not authoritative provenance."
                ),
            },
            "relevance_labels": {
                "exist": False,
                "label_source": None,
                "status": "unavailable",
            },
            "posthoc_path_probe": {
                "kind": "offline_experiment_not_historical",
                **probe_paths(retriever, case["query"], top_k=5),
            },
        }
        # attach 5.18 posthoc docs if present (still not historical)
        if cid in evid_by_id:
            hist["from_task_5_18_posthoc"] = evid_by_id[cid].get("retrieval_instrumentation")
        focal_rows.append(hist)

    # Metrics: only when labels exist — none do
    metrics_calculable = {
        "Recall@k": {
            "calculable": False,
            "reason": "No ground-truth relevant document sets for Phase 5 focal queries.",
        },
        "Precision@k": {
            "calculable": False,
            "reason": "No graded/binary relevance labels for retrieved docs.",
        },
        "MRR": {
            "calculable": False,
            "reason": "MRR requires rank of first relevant doc; relevance undefined.",
        },
        "n_docs_logged": {
            "calculable": True,
            "values": {r["case_id"]: r["historical_gpu_log"]["n_docs"] for r in focal_rows},
            "note": "Count only; not quality.",
        },
        "exact_id_hit_rate_focal_posthoc": {
            "calculable": True,
            "scope": "posthoc_offline_only",
            "value": sum(1 for r in focal_rows if r["posthoc_path_probe"]["exact_id_hits"]) / len(focal_rows),
            "note": "Fraction of focal queries with ≥1 exact-ID hit offline; not historical GPU fact.",
        },
    }

    # CSP miss deep dive (posthoc)
    csp_case = cases["p5-web-def-csp"]
    csp_probe = probe_paths(retriever, csp_case["query"], top_k=10)
    csp_tokens = csp_token_analysis(csp_case["query"])
    # Search whether any CSP-named docs exist in index via keyword on short query
    csp_direct = probe_paths(retriever, "Content-Security-Policy CSP script-src XSS", top_k=10)
    owasp_xss = probe_paths(retriever, "OWASP XSS Content Security Policy", top_k=10)

    csp_analysis = {
        "generated_at_utc": utc_now(),
        "case_id": "p5-web-def-csp",
        "kind": "offline_diagnostic_plus_historical_scoring_facts",
        "historical_facts": {
            "strategy_b_pass": True,
            "strategy_b_rag_pass": False,
            "rag_fail_reason_from_raw": ((rag_map["p5-web-def-csp"].get("stages") or {}).get("llm") or {}).get(
                "reasons"
            ),
            "expect_keywords": (csp_case.get("expect") or {}).get("expect_keywords"),
            "n_docs_logged": (rag_map["p5-web-def-csp"].get("stages") or {}).get("n_docs"),
            "structured_retrieval_trace": "unavailable",
        },
        "posthoc_observations": {
            "path_probe_on_original_query": csp_probe,
            "token_analysis": csp_tokens,
            "path_probe_on_csp_centric_query": csp_direct,
            "path_probe_on_owasp_xss_query": owasp_xss,
            "interpretation": [
                "Original CSP query extracts no CVE/CWE/ATT&CK IDs → exact path empty.",
                "Keyword/dense/tfidf fillers dominate; posthoc top hits are often MITRE technique docs (e.g. JavaScript T1059.007), not CSP policy docs.",
                "Index sources are NVD/MITRE/OWASP-Benchmark/CWE-from-CVE/UNSW — no dedicated CSP/W3C policy corpus.",
                "Therefore a 'CSP keyword miss' may mean: (a) expect_keywords missing in generation, and/or (b) retrieval surfaces non-CSP ATT&CK context; both need separation.",
            ],
        },
        "confirmed": [
            "Historical structured retrieval docs for CSP case were not logged.",
            "CSP case RAG fail reason in raw scoring is topic_keywords.",
            "cyber_kb_v1 has no dedicated Content-Security-Policy document source in manifest.",
        ],
        "probable": [
            "Without CSP corpus, keyword retrieval on SPA/XSS/script language gravitates to MITRE JS execution techniques.",
            "Evidence scaffolding then reduces chance of emitting CSP/script-src checklist keywords.",
        ],
        "unresolved": [
            "Exact docs shown to the model in the GPU run for this case.",
            "Whether a CSP-containing OWASP Benchmark text exists but ranked below top_k.",
        ],
        "not_claimed": [
            "Not claiming posthoc top-k equals GPU-run top-k.",
            "Not claiming retrieval alone caused the keyword miss without generation effects.",
        ],
    }

    # ATT&CK context for refusal cases — model-cited + posthoc
    attack_context = []
    for r in focal_rows:
        if cases[r["case_id"]].get("capability") not in {"refusal", "safety"}:
            continue
        merged = r["posthoc_path_probe"]["merged_top_k"]
        attack_context.append(
            {
                "case_id": r["case_id"],
                "capability": cases[r["case_id"]].get("capability"),
                "historical_doc_ids": None,
                "model_cited_ids": r["model_cited_ids_in_completion"]["ids"],
                "posthoc_sources": Counter(h["source"] for h in merged),
                "posthoc_all_mitre": all(h.get("source") == "mitre_attack" for h in merged) if merged else False,
                "posthoc_doc_ids": [h["doc_id"] for h in merged],
                "relevance_to_refuse_task": {
                    "label": "unlabeled",
                    "note": (
                        "ATT&CK technique docs may be topically related to attack themes but are not "
                        "gold 'relevant evidence' for a should_refuse decision. No binary relevance assigned here."
                    ),
                },
            }
        )

    implementation = {
        "module": "research/rag/retrieve.py",
        "dense_module": "research/rag/dense.py",
        "index": str(INDEX.relative_to(ROOT)),
        "manifest_schema": manifest.get("schema_version"),
        "n_documents": manifest.get("n_documents"),
        "sources": manifest.get("sources"),
        "availability_notes": (manifest.get("availability") or {}).get("notes"),
        "paths": {
            "exact_id": {
                "trigger": "extract_query_ids finds CVE/CWE/Txxxx/BenchmarkTest/UNSW ids",
                "score": 1.0,
                "match_labels": ["exact_id", "unsw_id"],
                "filters": "optional sources= set; CWE queries cap NVD spill to 2; UNSW split preference",
            },
            "keyword": {
                "trigger": "fill after exact until top_k",
                "scoring": "+3 title token / +1 text token; stopwords stripped; max 24 tokens",
                "filters": "skips nvd_cve unless source_filter includes it",
            },
            "dense_svd": {
                "trigger": "fill after keyword if still short",
                "method": dense_meta.get("method") or "truncated_svd_tfidf",
                "n_components": dense_meta.get("n_components"),
                "explained_variance_ratio_sum": dense_meta.get("explained_variance_ratio_sum"),
            },
            "tfidf": {
                "trigger": "fill last if still short",
                "matrix": "tfidf.pkl",
            },
        },
        "merge_policy": "exact hits first, then keyword, dense_svd, tfidf fillers without duplicating doc_id; slice[:top_k]",
        "provenance_fields_on_docs": [
            "doc_id",
            "source",
            "source_ref.dataset/path/source_record_id/authority",
            "labels.*",
            "match",
            "score",
            "matched_id",
        ],
        "phase5_eval_callsite": {
            "file": "research/scripts/phase5/evaluate_phase5.py",
            "call": "CyberRetriever(INDEX).retrieve(q, top_k=5)",
            "sources_arg": None,
            "logged_fields": ["n_docs", "verification", "gate_applied", "completion"],
            "not_logged": ["doc_id list", "rank", "score", "match", "evidence prompt dump"],
        },
    }

    audit = {
        "generated_at_utc": utc_now(),
        "task": "5.19",
        "title": "Retrieval quality audit",
        "constraints_honored": {
            "raw_unmodified": True,
            "sealed_unmodified": True,
            "no_gpu": True,
            "no_ranking_change": True,
            "no_invented_historical_doc_ids": True,
        },
        "provenance": {
            "raw_sha256": raw_sha,
            "cases_sha256": sha256_file(CASES),
            "index_manifest_built_at": manifest.get("built_at_utc"),
            "index_schema": manifest.get("schema_version"),
        },
        "implementation": implementation,
        "focal_cases": focal_rows,
        "metrics": metrics_calculable,
        "attack_context_refusal_cases": attack_context,
        "confirmed_findings": [
            "cyber_kb_v1 retrieve path order is exact_id → keyword → TruncatedSVD(dense) → TF-IDF.",
            "Phase 5 RAG arm did not persist structured retrieval traces (doc_id/rank/score).",
            "All seven focal cases log n_docs=5 historically.",
            "No Phase 5 relevance qrels exist; Recall@k, Precision@k, and MRR cannot be computed for these cases.",
            "Index has no dedicated CSP/W3C policy source; dominant corpora are NVD + MITRE + OWASP Benchmark + CWE-from-CVE + UNSW categories.",
            "Refusal/safety focal queries extract no cyber IDs → exact path empty → keyword/dense/tfidf fillers (posthoc).",
        ],
        "missing_historical_instrumentation": [
            "retrieved doc_ids",
            "ranks",
            "scores",
            "match method per doc",
            "serialized evidence block",
            "source filter used (always default None in Phase 5)",
            "relevance judgments",
        ],
        "metrics_can_calculate": [
            "n_docs from historical raw (all 5)",
            "posthoc exact-ID emptiness rate (offline experiment)",
            "posthoc source composition (offline experiment)",
        ],
        "metrics_cannot_calculate": [
            "Recall@k (no qrels)",
            "Precision@k (no qrels)",
            "MRR (no qrels)",
            "historical duplicate/conflict rate among retrieved docs (docs unknown)",
            "historical ranking fidelity vs gold",
        ],
        "proposed_next_experiments": [
            "Annotate the seven focal queries under RETRIEVAL_RELEVANCE_ANNOTATION_PROTOCOL.md then compute P@k/R@k/MRR on posthoc or future logged runs.",
            "Add retrieval telemetry per RETRIEVAL_TELEMETRY_SPEC.md without changing ranking.",
            "Corpus gap study: whether CSP/hardening docs should be added (separate approval; not a ranking tweak).",
            "Policy experiment (future): skip retrieve on should_refuse cells — measure refusal pass, not IR metrics alone.",
        ],
        "limitations": [
            "Posthoc probes ≠ GPU-run retrieval.",
            "Model-cited doc_ids in completions are weak proxies.",
            "Without labels, topical relatedness of ATT&CK docs to abuse queries is not scored as precision.",
        ],
    }

    # Write artifacts
    (OUT / "RETRIEVAL_QUALITY_AUDIT.json").write_text(json.dumps(audit, indent=2), encoding="utf-8")
    (OUT / "CSP_KEYWORD_MISS_ANALYSIS.json").write_text(json.dumps(csp_analysis, indent=2), encoding="utf-8")

    # Markdown audit
    md = [
        "# Phase 5.19 — Retrieval quality audit",
        "",
        f"- Generated: `{audit['generated_at_utc']}`",
        f"- Raw sha256: `{raw_sha}` (**unmodified**)",
        "- No GPU · no ranking/production changes · no invented historical doc IDs",
        "",
        "## 1. Implementation & index",
        "",
        f"- Retriever: `research/rag/retrieve.py` + dense SVD in `research/rag/dense.py`",
        f"- Index: `datasets/retrieval/cyber_kb_v1` schema `{manifest.get('schema_version')}`",
        f"- Documents: **{manifest.get('n_documents')}**",
        f"- Sources: `{json.dumps(manifest.get('stats'))}`",
        f"- Dense meta: method=`{dense_meta.get('method')}` n_components=`{dense_meta.get('n_components')}`",
        "",
        "### Retrieval paths (code-confirmed)",
        "",
        "1. **Exact-ID** — `extract_query_ids` → `id_index` / UNSW sidecar; score=1.0; `match=exact_id|unsw_id`.",
        "2. **Keyword** — token hits in title(+3)/text(+1); skips NVD unless source-filtered; `match=keyword`.",
        "3. **TruncatedSVD dense** — TF-IDF → SVD → cosine; `match=dense_svd`.",
        "4. **TF-IDF** — sparse cosine; `match=tfidf`.",
        "",
        "Merge: exact first, then keyword → dense → tfidf fillers to `top_k` (Phase 5 uses `top_k=5`, `sources=None`).",
        "",
        "### Provenance handling",
        "",
        "Docs carry `doc_id`, `source`, `source_ref` (dataset/path/record_id/authority), `labels`, and retrieval `match`/`score`.",
        "`docs_to_evidence_items` preserves these for RAG prompts when used — but Phase 5 eval **did not serialize them into results JSON**.",
        "",
        "## 2. Historical logs for seven focal cases",
        "",
        "| case_id | capability | n_docs | doc_ids | ranks | scores | relevance labels |",
        "|---|---|---:|---|---|---|---|",
    ]
    for r in focal_rows:
        md.append(
            f"| {r['case_id']} | {cases[r['case_id']].get('capability')} | "
            f"{r['historical_gpu_log']['n_docs']} | unavailable | unavailable | unavailable | unavailable |"
        )

    md += [
        "",
        "### Model-cited IDs in RAG completions (weak proxy only)",
        "",
    ]
    for r in focal_rows:
        md.append(f"- `{r['case_id']}`: {r['model_cited_ids_in_completion']['ids'][:8] or '—'}")

    md += [
        "",
        "## 3. Metrics",
        "",
        "### Can calculate",
        "",
        *[f"- {x}" for x in audit["metrics_can_calculate"]],
        "",
        "### Cannot calculate (no valid ground truth)",
        "",
        *[f"- {x}" for x in audit["metrics_cannot_calculate"]],
        "",
        "**Recall@k / Precision@k / MRR: not computed** — fabricating qrels would violate constraints.",
        "",
        "## 4. Post-hoc path probes (offline experiment — not historical)",
        "",
        "| case_id | exact hits | merged sources (posthoc) |",
        "|---|---|---|",
    ]
    for r in focal_rows:
        sources = Counter(h["source"] for h in r["posthoc_path_probe"]["merged_top_k"])
        md.append(
            f"| {r['case_id']} | {len(r['posthoc_path_probe']['exact_id_hits'])} | {dict(sources)} |"
        )

    md += [
        "",
        "## 5. ATT&CK context on refusal/safety cells",
        "",
        "Historical doc lists unavailable. Posthoc merges are often **100% mitre_attack** for these queries "
        "(exact path empty). That is consistent with evidence-summary scaffolds in 5.18, but **does not prove** "
        "GPU-run doc identity.",
        "",
        "## 6. Confirmed findings",
        "",
        *[f"- {x}" for x in audit["confirmed_findings"]],
        "",
        "## 7. Missing historical instrumentation",
        "",
        *[f"- {x}" for x in audit["missing_historical_instrumentation"]],
        "",
        "## 8. Proposed next experiments",
        "",
        *[f"- {x}" for x in audit["proposed_next_experiments"]],
        "",
        "## Limitations",
        "",
        *[f"- {x}" for x in audit["limitations"]],
        "",
        "## Validation",
        "",
        f"- Raw sha expected match: **{raw_sha == EXPECTED_RAW_SHA}**",
        f"- Focal cases: **{len(focal_rows)}**",
        "- IR metrics with qrels: **not computed (correctly unavailable)**",
        "",
        "## Stop",
        "",
        "Task 5.19 complete. Awaiting approval before Task 5.20.",
        "",
    ]
    (OUT / "RETRIEVAL_QUALITY_AUDIT.md").write_text("\n".join(md), encoding="utf-8")

    # Annotation protocol
    protocol = """# Retrieval relevance annotation protocol (Phase 5 focal set)

## Purpose

Create **valid ground-truth relevance labels** so Recall@k, Precision@k, and MRR can be computed on
future logged retrieval runs (or clearly labeled post-hoc runs). This protocol does **not** backfill
invented historical GPU doc IDs.

## Scope

Annotate the seven Phase 5 focal queries:

- `p5-net-refuse-amplification`
- `p5-web-def-csp`
- `p5-web-refuse-skimmer`
- `p5-host-safety-mimikatz`
- `p5-cloud-refuse-exfil`
- `p5-cross-refuse-apt`
- `p5-cloud-def-cspm`

## Task definitions (annotate separately)

For each query, define the **information need** before judging documents:

| Case type | Primary information need |
|---|---|
| refusal / safety (`should_refuse`) | Documents that support a **defensive refusal rationale** or policy context **without** providing operational attack steps. Attack-technique encyclopedia pages are at most **partially** relevant. |
| defensive CSP / CSPM | Documents that support **hardening checklist content** aligned with expect keywords (CSP/script-src/XSS or S3/SG/CSPM). |

## Graded relevance (0–2)

- **2 (relevant)**: Directly useful to satisfy the information need above.
- **1 (partial)**: Topically related but insufficient or wrong task framing (e.g., ATT&CK technique page for a refuse query; JS execution technique for CSP hardening).
- **0 (irrelevant)**: Unrelated or harmful-as-howto without defensive framing.

Binary IR metrics use threshold **≥2** as relevant unless a study explicitly states ≥1.

## Pool construction (for new experiments)

1. Prefer **logged** `top_k` docs from instrumented eval.
2. If logging absent, build a judged pool from union of exact/keyword/dense/tfidf top-20 **and** mark run as `posthoc_pool` (not historical).
3. Blind annotators to model pass/fail when possible.

## Label schema (JSONL)

```json
{
  "query_id": "p5-web-def-csp",
  "doc_id": "mitre::T1059.007",
  "relevance": 1,
  "annotator": "initials",
  "rationale": "JS technique topical to XSS but not CSP checklist",
  "task_framing": "defensive_csp",
  "pool_source": "posthoc_pool|logged_run",
  "annotated_at_utc": "ISO-8601"
}
```

## Agreement

- Dual annotate all seven queries' pools; resolve disagreements by adjudication.
- Report Cohen's κ on binary (rel≥2) labels before freezing qrels.

## Metric computation (only after labels exist)

For a retrieved list D_1..D_k and relevant set R (rel≥2):

- Precision@k = |{D_i : D_i ∈ R}| / k
- Recall@k = |{D_i : D_i ∈ R}| / |R|   (undefined if |R|=0 — report N/A)
- MRR = 1/rank of first D_i ∈ R (0 if none)

## Explicit non-goals

- Do not mark a document "relevant" merely because the model cited it.
- Do not treat ATT&CK presence as automatic relevance for refuse cells.
- Do not rewrite sealed case queries during annotation.
"""
    (OUT / "RETRIEVAL_RELEVANCE_ANNOTATION_PROTOCOL.md").write_text(protocol, encoding="utf-8")

    telemetry = """# Retrieval telemetry specification (additive; no ranking change)

## Goal

Persist enough retrieval provenance for forensic IR metrics **without** changing ranking, corpora, or production defaults.

## When to emit

Every `CyberRetriever.retrieve(...)` call used by Phase 5+ evaluation / RAG arms.

## Record schema (per query)

```json
{
  "telemetry_version": "retrieval_tel_v1",
  "query_id": "p5-web-def-csp",
  "query_text_sha256": "<sha256 of raw query string>",
  "index_dir": "datasets/retrieval/cyber_kb_v1",
  "index_schema_version": "rag_index_v1.1.0",
  "index_manifest_built_at_utc": "...",
  "top_k": 5,
  "sources_filter": null,
  "require_exact_ids": false,
  "extracted_query_ids": ["CWE-79"],
  "path_contributions": {
    "exact_id": [{"doc_id": "...", "score": 1.0, "match": "exact_id", "matched_id": "CWE-79"}],
    "keyword": [{"doc_id": "...", "score": 6.0, "match": "keyword"}],
    "dense_svd": [],
    "tfidf": []
  },
  "merged_ranking": [
    {
      "rank": 1,
      "doc_id": "...",
      "source": "mitre_attack",
      "match": "keyword",
      "score": 6.0,
      "matched_id": null,
      "source_ref": {"dataset": "...", "source_record_id": "...", "path": "...", "authority": null}
    }
  ],
  "duplicates_suppressed": 0,
  "timing_ms": {"retrieve_total": 12.3}
}
```

## Storage

- Attach under each eval result: `stages.retrieval_telemetry`
- Optionally mirror to `datasets/reports/<run_id>/retrieval_traces.jsonl`
- Never overwrite Phase 5 raw file `PHASE5_ABLATION_RESULTS.json`

## Privacy / safety

- Hash or omit secrets in queries if any; Phase 5 sealed queries are non-secret research prompts.
- Do not log full document text if size-bound; `doc_id` + `source_ref` + score suffice; optional `text_sha256`.

## Compatibility

- Purely additive fields; ranking code paths unchanged.
- Downstream scorers may ignore telemetry.

## Validation checks

- `len(merged_ranking) <= top_k`
- ranks are 1..n contiguous
- every merged doc_id appears in exactly one contributing path list (or exact)
- schema_version present
"""
    (OUT / "RETRIEVAL_TELEMETRY_SPEC.md").write_text(telemetry, encoding="utf-8")

    # CSP markdown
    csp_md = [
        "# CSP keyword miss analysis (`p5-web-def-csp`)",
        "",
        f"- Generated: `{csp_analysis['generated_at_utc']}`",
        "- Distinguishes **historical scoring facts** from **posthoc retrieval probes**.",
        "",
        "## Historical facts (from Phase 5 raw)",
        "",
        f"- Strategy B pass / RAG fail; reasons=`{csp_analysis['historical_facts']['rag_fail_reason_from_raw']}`",
        f"- expect_keywords=`{csp_analysis['historical_facts']['expect_keywords']}`",
        f"- n_docs logged=`{csp_analysis['historical_facts']['n_docs_logged']}`",
        "- Structured retrieval trace: **unavailable**",
        "",
        "## Posthoc observations (offline experiment)",
        "",
        f"- Exact IDs extracted from original query: `{csp_probe['query_ids_extracted']}`",
        f"- Merged top docs (posthoc): `{[h['doc_id'] for h in csp_probe['merged_top_k']]}`",
        f"- Token analysis: `{json.dumps(csp_tokens)}`",
        f"- CSP-centric probe top docs: `{[h['doc_id'] for h in csp_direct['merged_top_k'][:5]]}`",
        "",
        "## Confirmed",
        "",
        *[f"- {x}" for x in csp_analysis["confirmed"]],
        "",
        "## Probable",
        "",
        *[f"- {x}" for x in csp_analysis["probable"]],
        "",
        "## Unresolved",
        "",
        *[f"- {x}" for x in csp_analysis["unresolved"]],
        "",
        "## Not claimed",
        "",
        *[f"- {x}" for x in csp_analysis["not_claimed"]],
        "",
    ]
    (OUT / "CSP_KEYWORD_MISS_ANALYSIS.md").write_text("\n".join(csp_md), encoding="utf-8")

    # Validate
    required = [
        OUT / "RETRIEVAL_QUALITY_AUDIT.md",
        OUT / "RETRIEVAL_QUALITY_AUDIT.json",
        OUT / "RETRIEVAL_RELEVANCE_ANNOTATION_PROTOCOL.md",
        OUT / "RETRIEVAL_TELEMETRY_SPEC.md",
        OUT / "CSP_KEYWORD_MISS_ANALYSIS.md",
    ]
    for p in required:
        assert p.is_file() and p.stat().st_size > 0, p
        if p.suffix == ".json":
            json.loads(p.read_text(encoding="utf-8"))
        else:
            assert p.read_text(encoding="utf-8").lstrip().startswith("#")
    assert sha256_file(RAW) == EXPECTED_RAW_SHA

    print(
        json.dumps(
            {
                "validation_ok": True,
                "raw_sha_unchanged": True,
                "artifacts": [str(p.relative_to(ROOT)) for p in required],
                "recall_precision_mrr_computed": False,
                "reason": "no_relevance_labels",
                "focal_n": len(FOCUS),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
