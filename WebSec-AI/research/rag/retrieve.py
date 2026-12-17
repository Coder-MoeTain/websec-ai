#!/usr/bin/env python3
"""Retrieve cyber KB docs: exact ID first, then keyword + TF-IDF, with metadata filters."""

from __future__ import annotations

import argparse
import json
import pickle
import re
from pathlib import Path
from typing import Any

import numpy as np

from research.rag.prompting import format_evidence_block  # re-export for callers

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INDEX = ROOT / "datasets" / "retrieval" / "cyber_kb_v1"

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
CWE_RE = re.compile(r"\bCWE-\d+\b", re.I)
TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)
BENCH_RE = re.compile(r"\bBenchmarkTest\d+\b", re.I)
UNSW_EXPLICIT_RE = re.compile(
    r"\b(?:unsw[-_ ]?nb15|unsw)[-_ ]?(?:train|test)?[-_ ]?(?:id[=:#\s]*)?(\d+)\b",
    re.I,
)
UNSW_ID_EQ_RE = re.compile(r"\bid\s*=\s*(\d+)\b", re.I)
UNSW_RECORD_RE = re.compile(r"\bunsw-(train|test)-(\d+)\b", re.I)

# Prefer authoritative doc_id prefixes when many docs share an ID (e.g. CWE-89).
SOURCE_PRIORITY = {
    "cwe": 0,
    "nvd_cve": 1,
    "mitre_attack": 0,
    "owasp_benchmark": 0,
    "unsw_nb15": 0,
    "unsw_nb15_category": 1,
}


def extract_query_ids(text: str) -> list[str]:
    ids: list[str] = []
    for rx in (CVE_RE, CWE_RE, TECH_RE, BENCH_RE):
        ids.extend(m.group(0).upper() for m in rx.finditer(text or ""))
    for m in UNSW_RECORD_RE.finditer(text or ""):
        ids.append(f"UNSW-{m.group(1).upper()}-{m.group(2)}")
    # Contextual UNSW numeric ids (only when UNSW mentioned or id= pattern in unsw sentence)
    lower = (text or "").lower()
    if "unsw" in lower:
        for m in UNSW_EXPLICIT_RE.finditer(text or ""):
            ids.append(f"UNSW-TRAIN-{m.group(1)}")
            ids.append(f"UNSW-TEST-{m.group(1)}")
            ids.append(m.group(1))
        for m in UNSW_ID_EQ_RE.finditer(text or ""):
            ids.append(f"UNSW-TRAIN-{m.group(1)}")
            ids.append(f"UNSW-TEST-{m.group(1)}")
            ids.append(m.group(1))
    # preserve order, unique
    seen: set[str] = set()
    out: list[str] = []
    for i in ids:
        key = i.upper() if not i.isdigit() else i
        if key not in seen:
            seen.add(key)
            out.append(i if i.isdigit() else i.upper())
    return out


def _source_rank(doc: dict[str, Any]) -> tuple[int, str]:
    src = str(doc.get("source") or "")
    return (SOURCE_PRIORITY.get(src, 50), str(doc.get("doc_id") or ""))


class CyberRetriever:
    def __init__(self, index_dir: Path | str = DEFAULT_INDEX):
        self.index_dir = Path(index_dir)
        self.docs_by_id: dict[str, dict[str, Any]] = {}
        docs_path = self.index_dir / "documents.jsonl"
        with docs_path.open(encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                doc = json.loads(line)
                self.docs_by_id[doc["doc_id"]] = doc
        self.id_index: dict[str, list[str]] = json.loads(
            (self.index_dir / "id_index.json").read_text(encoding="utf-8")
        )
        tfidf_path = self.index_dir / "tfidf.pkl"
        if tfidf_path.exists():
            with tfidf_path.open("rb") as handle:
                blob = pickle.load(handle)
            self.vectorizer = blob["vectorizer"]
            self.matrix = blob["matrix"]
            self.tfidf_doc_ids: list[str] = blob["doc_ids"]
        else:
            self.vectorizer = None
            self.matrix = None
            self.tfidf_doc_ids = []
        self.unsw_lookup: dict[str, dict[str, Any]] = {}
        self.unsw_by_doc_id: dict[str, dict[str, Any]] = {}
        unsw_path = self.index_dir / "unsw_id_index.json"
        if unsw_path.exists():
            self.unsw_lookup = json.loads(unsw_path.read_text(encoding="utf-8"))
            for doc in self.unsw_lookup.values():
                did = doc.get("doc_id")
                if did:
                    self.unsw_by_doc_id[did] = doc
                    # Also expose in docs_by_id for downstream consumers
                    self.docs_by_id.setdefault(did, doc)
        manifest_path = self.index_dir / "manifest.json"
        self.manifest: dict[str, Any] = (
            json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
        )
        self.dense = None
        self.last_retrieval_telemetry: dict[str, Any] | None = None
        try:
            from research.rag.dense import DenseIndex

            dense = DenseIndex(self.index_dir)
            self.dense = dense if dense.available else None
        except Exception:
            self.dense = None

    def _resolve_id_keys(self, qid: str) -> list[str]:
        keys = [qid.upper()]
        if qid.isdigit():
            keys.extend([f"UNSW-TRAIN-{qid}", f"UNSW-TEST-{qid}", qid])
        if qid.upper().startswith("UNSW-"):
            keys.append(qid.upper())
        # BenchmarkTest casing
        if qid.upper().startswith("BENCHMARKTEST"):
            keys.append(qid.upper())
            # also title-ish
            m = re.match(r"BENCHMARKTEST(\d+)$", qid.upper())
            if m:
                keys.append(f"BenchmarkTest{m.group(1)}")
                keys.append(f"BENCHMARKTEST{m.group(1)}")
        # unique preserve
        seen: set[str] = set()
        out: list[str] = []
        for k in keys:
            ku = k.upper() if not k.isdigit() else k
            if ku not in seen:
                seen.add(ku)
                out.append(k if k.isdigit() else k.upper())
        return out

    def _exact(
        self,
        query_ids: list[str],
        source_filter: set[str] | None = None,
        *,
        prefer_unsw_split: str | None = None,
    ) -> list[dict[str, Any]]:
        hits: list[dict[str, Any]] = []
        seen: set[str] = set()
        for qid in query_ids:
            candidates: list[dict[str, Any]] = []
            for key in self._resolve_id_keys(qid):
                for doc_id in self.id_index.get(key.upper(), []) + self.id_index.get(key, []):
                    if doc_id in seen:
                        continue
                    doc = self.docs_by_id.get(doc_id)
                    if not doc:
                        continue
                    if source_filter and doc.get("source") not in source_filter:
                        continue
                    candidates.append(doc)
                # UNSW sidecar
                for ukey in (key.upper(), key, f"train:{key}", f"test:{key}"):
                    if ukey in self.unsw_lookup:
                        doc = self.unsw_lookup[ukey]
                        if doc["doc_id"] in seen:
                            continue
                        if source_filter and doc.get("source") not in source_filter:
                            continue
                        candidates.append(doc)
                    # also train:/test: with numeric
                    if key.isdigit() or key.upper().startswith("UNSW-"):
                        num = re.sub(r"^UNSW-(TRAIN|TEST)-", "", key.upper())
                        for split in ("train", "test"):
                            uk = f"{split}:{num}"
                            if uk in self.unsw_lookup:
                                doc = self.unsw_lookup[uk]
                                if doc["doc_id"] not in seen:
                                    if not source_filter or doc.get("source") in source_filter:
                                        candidates.append(doc)

            # Prefer authoritative sources; prefer requested UNSW split; cap CVE spill for CWE
            def _rank(doc: dict[str, Any]) -> tuple:
                base = _source_rank(doc)
                split = (doc.get("labels") or {}).get("official_split")
                split_penalty = 0
                if prefer_unsw_split and doc.get("source") == "unsw_nb15":
                    split_penalty = 0 if split == prefer_unsw_split else 1
                return (split_penalty, base[0], base[1])

            candidates = sorted(candidates, key=_rank)
            is_cwe_query = bool(CWE_RE.fullmatch(qid.upper()) if not qid.isdigit() else False) or (
                qid.upper().startswith("CWE-")
            )
            limited = []
            for doc in candidates:
                if doc["doc_id"] in seen:
                    continue
                if is_cwe_query and doc.get("source") == "nvd_cve":
                    # keep at most 2 NVD examples after primary CWE doc
                    nvd_count = sum(1 for h in limited if h.get("source") == "nvd_cve")
                    if nvd_count >= 2:
                        continue
                limited.append(doc)
                seen.add(doc["doc_id"])
                if len(limited) >= 8:
                    break
            for doc in limited:
                method = "unsw_id" if doc.get("source") == "unsw_nb15" else "exact_id"
                hits.append(
                    {
                        **doc,
                        "score": 1.0,
                        "match": method,
                        "matched_id": qid.upper() if not qid.isdigit() else qid,
                    }
                )
        return hits

    def _keyword(self, query: str, top_k: int, source_filter: set[str] | None = None) -> list[dict[str, Any]]:
        tokens = [t.lower() for t in re.findall(r"[a-zA-Z0-9][a-zA-Z0-9\-_.]{2,}", query or "")]
        if not tokens:
            return []
        # Prefer distinctive tokens
        stop = {
            "the",
            "and",
            "for",
            "with",
            "this",
            "that",
            "from",
            "what",
            "which",
            "describe",
            "explain",
            "using",
            "only",
            "record",
            "source",
        }
        tokens = [t for t in tokens if t not in stop][:24]
        scored: list[tuple[float, str]] = []
        for doc_id, doc in self.docs_by_id.items():
            if source_filter and doc.get("source") not in source_filter:
                continue
            # Skip huge CVE dump for pure keyword unless source filtered to nvd
            if doc.get("source") == "nvd_cve" and not source_filter:
                continue
            text = (doc.get("text") or "").lower()
            title = (doc.get("title") or "").lower()
            hit = 0
            for tok in tokens:
                if tok in title:
                    hit += 3
                elif tok in text:
                    hit += 1
            if hit > 0:
                scored.append((float(hit), doc_id))
        scored.sort(key=lambda x: (-x[0], x[1]))
        hits = []
        for score, doc_id in scored[:top_k]:
            doc = self.docs_by_id[doc_id]
            hits.append({**doc, "score": score, "match": "keyword", "matched_id": None})
        return hits

    def _tfidf(self, query: str, top_k: int, source_filter: set[str] | None = None) -> list[dict[str, Any]]:
        if self.vectorizer is None or not query.strip():
            return []
        q = self.vectorizer.transform([query])
        scores = (self.matrix @ q.T).toarray().ravel()
        if scores.size == 0:
            return []
        k = min(max(top_k * 5, top_k), scores.size)
        idx = np.argpartition(scores, -k)[-k:]
        idx = idx[np.argsort(scores[idx])[::-1]]
        hits = []
        for i in idx:
            if scores[i] <= 0:
                continue
            doc_id = self.tfidf_doc_ids[i]
            doc = self.docs_by_id.get(doc_id)
            if not doc:
                continue
            if source_filter and doc.get("source") not in source_filter:
                continue
            hits.append({**doc, "score": float(scores[i]), "match": "tfidf", "matched_id": None})
            if len(hits) >= top_k:
                break
        return hits

    def _dense(self, query: str, top_k: int, source_filter: set[str] | None = None) -> list[dict[str, Any]]:
        if self.dense is None or self.vectorizer is None or not query.strip():
            return []
        q = self.vectorizer.transform([query])
        qvec = self.dense.query_vector(q)
        if qvec is None:
            return []
        hits = []
        for doc_id, score in self.dense.search(qvec, top_k=max(top_k * 3, top_k)):
            doc = self.docs_by_id.get(doc_id)
            if not doc:
                continue
            if source_filter and doc.get("source") not in source_filter:
                continue
            hits.append({**doc, "score": float(score), "match": "dense_svd", "matched_id": None})
            if len(hits) >= top_k:
                break
        return hits

    def retrieve(
        self,
        query: str,
        top_k: int = 5,
        tfidf_k: int = 5,
        sources: list[str] | None = None,
        require_exact_ids: bool = False,
    ) -> list[dict[str, Any]]:
        """Retrieve docs. Ranking/behavior unchanged from RAG V1.

        Optional additive telemetry is available via retrieve_with_telemetry().
        """
        docs, _telemetry = self._retrieve_impl(
            query,
            top_k=top_k,
            tfidf_k=tfidf_k,
            sources=sources,
            require_exact_ids=require_exact_ids,
            collect_telemetry=False,
        )
        return docs

    def retrieve_with_telemetry(
        self,
        query: str,
        top_k: int = 5,
        tfidf_k: int = 5,
        sources: list[str] | None = None,
        require_exact_ids: bool = False,
        *,
        request_id: str | None = None,
        query_id: str | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Same ranking as retrieve(); also returns structured telemetry."""
        docs, telemetry = self._retrieve_impl(
            query,
            top_k=top_k,
            tfidf_k=tfidf_k,
            sources=sources,
            require_exact_ids=require_exact_ids,
            collect_telemetry=True,
            request_id=request_id,
            query_id=query_id,
        )
        self.last_retrieval_telemetry = telemetry
        return docs, telemetry

    def _retrieve_impl(
        self,
        query: str,
        *,
        top_k: int = 5,
        tfidf_k: int = 5,
        sources: list[str] | None = None,
        require_exact_ids: bool = False,
        collect_telemetry: bool = False,
        request_id: str | None = None,
        query_id: str | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
        from research.rag.telemetry import (
            TelemetryTimer,
            _hit_summary,
            build_merged_ranking,
            empty_telemetry_shell,
            new_request_id,
        )

        timer = TelemetryTimer() if collect_telemetry else None
        telemetry: dict[str, Any] | None = None
        if collect_telemetry:
            telemetry = empty_telemetry_shell(
                query=query,
                top_k=top_k,
                sources=sources,
                require_exact_ids=require_exact_ids,
                index_dir=self.index_dir,
                manifest=self.manifest,
                request_id=request_id or new_request_id(),
                query_id=query_id,
            )

        try:
            source_filter = set(sources) if sources else None
            qids = extract_query_ids(query)
            if telemetry is not None:
                telemetry["extracted_query_ids"] = list(qids)
            prefer_unsw = None
            ql = (query or "").lower()
            if "unsw" in ql:
                if "train" in ql or "training" in ql:
                    prefer_unsw = "train"
                elif re.search(r"\btest\b", ql):
                    prefer_unsw = "test"
            exact = self._exact(qids, source_filter=source_filter, prefer_unsw_split=prefer_unsw)
            if timer is not None:
                timer.mark("exact_id")
            if telemetry is not None:
                telemetry["path_contributions"]["exact_id"] = [_hit_summary(h) for h in exact]

            if require_exact_ids:
                docs = exact[:top_k]
                if telemetry is not None and timer is not None:
                    telemetry["merged_ranking"] = build_merged_ranking(docs)
                    telemetry["empty_retrieval"] = len(docs) == 0
                    telemetry["fallback_used"] = False
                    telemetry["timing_ms"] = timer.as_ms()
                return docs, telemetry

            seen = {h["doc_id"] for h in exact}
            fillers: list[dict[str, Any]] = []
            duplicates_suppressed = 0
            fallback_paths_used: list[str] = []

            if len(exact) < top_k:
                keyword_added: list[dict[str, Any]] = []
                for h in self._keyword(query, top_k=max(tfidf_k, top_k), source_filter=source_filter):
                    if h["doc_id"] in seen:
                        duplicates_suppressed += 1
                        continue
                    fillers.append(h)
                    keyword_added.append(h)
                    seen.add(h["doc_id"])
                    if len(exact) + len(fillers) >= top_k:
                        break
                if telemetry is not None:
                    telemetry["path_contributions"]["keyword"] = [_hit_summary(h) for h in keyword_added]
                if keyword_added:
                    fallback_paths_used.append("keyword")
            if timer is not None:
                timer.mark("keyword")

            if len(exact) + len(fillers) < top_k:
                dense_added: list[dict[str, Any]] = []
                for h in self._dense(query, top_k=max(tfidf_k, top_k), source_filter=source_filter):
                    if h["doc_id"] in seen:
                        duplicates_suppressed += 1
                        continue
                    fillers.append(h)
                    dense_added.append(h)
                    seen.add(h["doc_id"])
                    if len(exact) + len(fillers) >= top_k:
                        break
                if telemetry is not None:
                    telemetry["path_contributions"]["dense_svd"] = [_hit_summary(h) for h in dense_added]
                if dense_added:
                    fallback_paths_used.append("dense_svd")
            if timer is not None:
                timer.mark("dense_svd")

            if len(exact) + len(fillers) < top_k:
                tfidf_added: list[dict[str, Any]] = []
                for h in self._tfidf(query, top_k=max(tfidf_k, top_k), source_filter=source_filter):
                    if h["doc_id"] in seen:
                        duplicates_suppressed += 1
                        continue
                    fillers.append(h)
                    tfidf_added.append(h)
                    seen.add(h["doc_id"])
                    if len(exact) + len(fillers) >= top_k:
                        break
                if telemetry is not None:
                    telemetry["path_contributions"]["tfidf"] = [_hit_summary(h) for h in tfidf_added]
                if tfidf_added:
                    fallback_paths_used.append("tfidf")
            if timer is not None:
                timer.mark("tfidf")

            docs = (exact + fillers)[:top_k]
            if telemetry is not None and timer is not None:
                telemetry["merged_ranking"] = build_merged_ranking(docs)
                telemetry["duplicates_suppressed"] = duplicates_suppressed
                telemetry["empty_retrieval"] = len(docs) == 0
                telemetry["fallback_used"] = bool(fallback_paths_used)
                telemetry["fallback_paths_used"] = fallback_paths_used
                telemetry["timing_ms"] = timer.as_ms()
                telemetry["telemetry_ok"] = True
            return docs, telemetry
        except Exception as exc:  # noqa: BLE001 — isolate telemetry failures from retrieval
            # If ranking already produced docs we must not lose them. Re-run bare path only if needed.
            if collect_telemetry:
                try:
                    # Ranking path without telemetry collection
                    docs, _ = self._retrieve_impl(
                        query,
                        top_k=top_k,
                        tfidf_k=tfidf_k,
                        sources=sources,
                        require_exact_ids=require_exact_ids,
                        collect_telemetry=False,
                    )
                except Exception:
                    docs = []
                shell = empty_telemetry_shell(
                    query=query,
                    top_k=top_k,
                    sources=sources,
                    require_exact_ids=require_exact_ids,
                    index_dir=self.index_dir,
                    manifest=self.manifest,
                    request_id=request_id or new_request_id(),
                    query_id=query_id,
                )
                shell["telemetry_ok"] = False
                shell["telemetry_error"] = f"{type(exc).__name__}: {exc}"[:400]
                shell["empty_retrieval"] = len(docs) == 0
                shell["merged_ranking"] = build_merged_ranking(docs)
                return docs, shell
            raise


def docs_to_evidence_items(docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    items = []
    for doc in docs:
        ref = doc.get("source_ref") or {}
        labels = doc.get("labels") or {}
        items.append(
            {
                "doc_id": doc.get("doc_id"),
                "source": doc.get("source"),
                "record_identifier": ref.get("source_record_id") or doc.get("doc_id"),
                "source_reference": {
                    "dataset": ref.get("dataset") or doc.get("source"),
                    "source_record_id": ref.get("source_record_id"),
                    "record_id": ref.get("record_id"),
                    "path": ref.get("path"),
                    "authority": ref.get("authority"),
                    "collection": ref.get("collection"),
                },
                "evidence_fields": {
                    k: labels.get(k)
                    for k in (
                        "cve_id",
                        "cwe_id",
                        "cwe_ids",
                        "technique_ids",
                        "name",
                        "test_name",
                        "category",
                        "is_vulnerable",
                        "attack_cat",
                        "label",
                        "cvss_severity",
                        "official_split",
                    )
                    if k in labels
                },
                "text_excerpt": (doc.get("text") or "")[:1200],
                "retrieval_method": doc.get("match") or "unknown",
                "matched_id": doc.get("matched_id"),
                "score": float(doc.get("score") or 0.0),
                "labels": labels,
            }
        )
    return items


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--index", default=str(DEFAULT_INDEX))
    parser.add_argument("--query", required=True)
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--sources", nargs="*", default=None)
    args = parser.parse_args()
    retriever = CyberRetriever(args.index)
    hits = retriever.retrieve(args.query, top_k=args.top_k, sources=args.sources)
    print(
        json.dumps(
            {"query_ids": extract_query_ids(args.query), "hits": hits},
            indent=2,
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
