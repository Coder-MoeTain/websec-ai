#!/usr/bin/env python3
"""Build retrieval corpus + ID index + TF-IDF from normalized cyber datasets."""

from __future__ import annotations

import argparse
import json
import pickle
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from sklearn.feature_extraction.text import TfidfVectorizer

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT = ROOT / "datasets" / "retrieval" / "cyber_kb_v1"

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
CWE_RE = re.compile(r"\bCWE-\d+\b", re.I)
TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
BENCH_RE = re.compile(r"\bBenchmarkTest\d+\b", re.I)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _text_join(*parts: Any) -> str:
    vals = []
    for part in parts:
        if part is None:
            continue
        if isinstance(part, (list, tuple)):
            vals.extend(str(x) for x in part if x is not None)
        else:
            vals.append(str(part))
    return " ".join(v for v in vals if v and v.strip())


def iter_jsonl(path: Path) -> Iterable[dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def doc_from_nvd(row: dict[str, Any]) -> dict[str, Any] | None:
    finding = row.get("finding") or {}
    inp = row.get("input") or {}
    source = row.get("source") or {}
    cve_id = finding.get("cve_id") or inp.get("cve_id") or source.get("source_record_id")
    if not cve_id:
        return None
    cve_id = str(cve_id).upper()
    weaknesses = finding.get("weaknesses") or []
    cwe_ids: list[str] = []
    for w in weaknesses:
        for cid in w.get("cwe_ids") or []:
            cid_s = str(cid).upper()
            if cid_s.startswith("CWE-"):
                cwe_ids.append(cid_s)
    cwe_ids = sorted(set(cwe_ids))
    desc = inp.get("description") or ""
    cvss = finding.get("cvss") or []
    severity = None
    if cvss:
        severity = cvss[0].get("base_severity")
    text = _text_join(
        cve_id,
        desc,
        cwe_ids,
        severity,
        (row.get("labels") or {}).get("vuln_status"),
    )
    return {
        "doc_id": f"nvd::{cve_id}",
        "source": "nvd_cve",
        "ids": [cve_id, *cwe_ids],
        "title": cve_id,
        "text": text[:4000],
        "labels": {
            "cve_id": cve_id,
            "cwe_ids": cwe_ids,
            "cvss_severity": severity,
        },
        "source_ref": {
            "dataset": "nvd_cve",
            "source_record_id": source.get("source_record_id") or cve_id,
            "record_id": row.get("record_id"),
            "path": "datasets/normalized/nvd_cve/nvd_cve.jsonl",
            "authority": "NVD CVE JSON 2.0",
        },
        "semantic": True,
    }


def doc_from_mitre_attack_pattern(row: dict[str, Any]) -> dict[str, Any] | None:
    source = row.get("source") or {}
    if source.get("source_object_type") != "attack-pattern":
        return None
    inp = row.get("input") or {}
    obj = inp.get("object") or {}
    name = inp.get("name") or obj.get("name") or ""
    desc = inp.get("description") or obj.get("description") or ""
    tech_ids: list[str] = []
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            tech_ids.append(str(ref["external_id"]).upper())
    # also scan labels/finding
    finding = row.get("finding") or {}
    for key in ("technique_id", "attack_id", "external_id"):
        if finding.get(key):
            tech_ids.append(str(finding[key]).upper())
    tech_ids = sorted(set(t for t in tech_ids if TECH_RE.fullmatch(t) or TECH_RE.match(t)))
    if not tech_ids and not name:
        return None
    primary = tech_ids[0] if tech_ids else source.get("source_record_id")
    platforms = obj.get("x_mitre_platforms") or inp.get("platforms") or []
    text = _text_join(primary, tech_ids, name, desc, platforms)
    return {
        "doc_id": f"mitre::{primary}",
        "source": "mitre_attack",
        "ids": tech_ids or [str(primary)],
        "title": f"{primary} {name}".strip(),
        "text": text[:4000],
        "labels": {
            "technique_ids": tech_ids,
            "name": name,
            "platforms": platforms,
            "object_type": "attack-pattern",
        },
        "source_ref": {
            "dataset": "mitre_attack",
            "source_record_id": source.get("source_record_id"),
            "collection": source.get("collection"),
            "record_id": row.get("record_id"),
            "path": "datasets/normalized/mitre_attack/mitre_attack_all.jsonl",
            "authority": "MITRE ATT&CK STIX",
        },
        "semantic": True,
    }


def doc_from_owasp(row: dict[str, Any]) -> dict[str, Any] | None:
    source = row.get("source") or {}
    inp = row.get("input") or {}
    finding = row.get("finding") or {}
    test_name = inp.get("test_name") or source.get("source_record_id")
    if not test_name:
        return None
    category = finding.get("category") or inp.get("category")
    cwe_ids = [str(x).upper() for x in (finding.get("cwe_ids") or [])]
    is_vuln = finding.get("is_vulnerable")
    if is_vuln is None:
        # evidence fallback
        for ev in row.get("evidence") or []:
            val = ev.get("value") or {}
            if "real_vulnerability" in val:
                is_vuln = val.get("real_vulnerability")
            if val.get("cwe") and not cwe_ids:
                cwe_ids = [str(val["cwe"]).upper()]
            if val.get("category") and not category:
                category = val.get("category")
    text = _text_join(
        test_name,
        category,
        cwe_ids,
        f"vulnerable={is_vuln}",
        inp.get("description"),
        "OWASP Benchmark expectedresults-1.2.csv",
    )
    ids = [str(test_name)] + cwe_ids
    return {
        "doc_id": f"owasp::{test_name}",
        "source": "owasp_benchmark",
        "ids": ids,
        "title": str(test_name),
        "text": text[:2000],
        "labels": {
            "test_name": str(test_name),
            "category": category,
            "cwe_ids": cwe_ids,
            "is_vulnerable": is_vuln,
        },
        "source_ref": {
            "dataset": "owasp_benchmark",
            "source_record_id": source.get("source_record_id") or test_name,
            "record_id": row.get("record_id"),
            "path": "datasets/normalized/owasp_benchmark/owasp_benchmark.jsonl",
            "authority": "expectedresults-1.2.csv",
        },
        "semantic": True,
    }


def docs_from_cwe_mapping(path: Path, limit_unique: int | None = None) -> list[dict[str, Any]]:
    """Create compact CWE docs from unique CWE IDs in CVE↔CWE mapping.

    Note: There is no standalone normalized CWE catalog in this repo; CWE
    identifiers are derived from the authoritative CVE↔CWE mapping extract.
    """
    seen: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(path):
        cwe_id = str(row.get("cwe_id") or "").upper()
        if not cwe_id.startswith("CWE-"):
            continue
        if cwe_id in seen:
            seen[cwe_id]["labels"]["n_cves"] = seen[cwe_id]["labels"].get("n_cves", 0) + 1
            continue
        seen[cwe_id] = {
            "doc_id": f"cwe::{cwe_id}",
            "source": "cwe",
            "ids": [cwe_id],
            "title": cwe_id,
            "text": _text_join(
                cwe_id,
                "Common Weakness Enumeration",
                row.get("relationship_type"),
                (row.get("evidence") or {}).get("weakness_source"),
            ),
            "labels": {
                "cwe_id": cwe_id,
                "n_cves": 1,
                "mapping_method": row.get("mapping_method"),
            },
            "source_ref": {
                "dataset": "cve_cwe_mapping",
                "source_record_id": cwe_id,
                "path": "datasets/processed/cve_cwe_attack/cve_cwe_mapping.jsonl",
            },
            "semantic": True,
        }
        if limit_unique and len(seen) >= limit_unique:
            break
    return list(seen.values())


_UNSW_FEATURE_KEYS = (
    "proto",
    "service",
    "state",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "rate",
    "dur",
)


def compact_unsw_doc(row: dict[str, Any], split: str) -> dict[str, Any] | None:
    source = row.get("source") or {}
    finding = row.get("finding") or {}
    inp = row.get("input") or {}
    feats = inp.get("features") or {}
    sid = source.get("source_record_id") or feats.get("id")
    if sid is None:
        return None
    sid_s = str(sid)
    attack_cat = finding.get("attack_cat")
    label = finding.get("label")
    keep = {k: feats.get(k) for k in _UNSW_FEATURE_KEYS if k in feats}
    text = _text_join(
        f"UNSW-NB15 {split} id={sid_s}",
        f"attack_cat={attack_cat}",
        f"label={label}",
        keep,
        "Authorized research flow triage only; not live packet capture.",
    )
    return {
        "doc_id": f"unsw::{split}::{sid_s}",
        "source": "unsw_nb15",
        "ids": [
            sid_s,
            f"UNSW-{split.upper()}-{sid_s}",
            f"unsw-{split}-{sid_s}",
            str(row.get("record_id") or ""),
        ],
        "title": f"UNSW-NB15 {split} id={sid_s}",
        "text": text[:1500],
        "labels": {
            "row_id": sid_s,
            "attack_cat": attack_cat,
            "label": label,
            "official_split": split,
            "features": keep,
        },
        "source_ref": {
            "dataset": "unsw_nb15",
            "source_record_id": sid_s,
            "record_id": row.get("record_id"),
            "path": f"datasets/normalized/unsw_nb15/unsw_nb15_{split}.jsonl",
            "authority": "UNSW-NB15 official CSV splits",
            "official_split": split,
        },
        "semantic": False,
    }


def build_unsw_category_docs(train_path: Path, test_path: Path) -> list[dict[str, Any]]:
    """Aggregate category docs for keyword/TF-IDF (not per-row semantic noise)."""
    counts: dict[str, dict[str, int]] = {"train": {}, "test": {}}
    for split, path in (("train", train_path), ("test", test_path)):
        if not path.exists():
            continue
        for row in iter_jsonl(path):
            cat = str((row.get("finding") or {}).get("attack_cat") or "Unknown")
            counts[split][cat] = counts[split].get(cat, 0) + 1
    docs: list[dict[str, Any]] = []
    for split, cats in counts.items():
        for cat, n in sorted(cats.items()):
            doc_id = f"unswcat::{split}::{cat}"
            docs.append(
                {
                    "doc_id": doc_id,
                    "source": "unsw_nb15_category",
                    "ids": [cat, f"UNSW-{cat.upper()}"],
                    "title": f"UNSW-NB15 {split} category {cat}",
                    "text": _text_join(
                        "UNSW-NB15",
                        split,
                        "attack_cat",
                        cat,
                        f"count={n}",
                        "Official partition label aggregate for research triage.",
                    ),
                    "labels": {"attack_cat": cat, "official_split": split, "count": n},
                    "source_ref": {
                        "dataset": "unsw_nb15",
                        "source_record_id": f"category:{split}:{cat}",
                        "path": f"datasets/normalized/unsw_nb15/unsw_nb15_{split}.jsonl",
                        "authority": "UNSW-NB15 official CSV splits",
                    },
                    "semantic": True,
                }
            )
    return docs


def build_unsw_id_index(
    train_path: Path,
    test_path: Path,
    *,
    max_per_split: int | None = None,
) -> dict[str, dict[str, Any]]:
    """Exact-ID sidecar for UNSW rows (kept out of TF-IDF by default)."""
    lookup: dict[str, dict[str, Any]] = {}
    for split, path in (("train", train_path), ("test", test_path)):
        if not path.exists():
            continue
        n = 0
        for row in iter_jsonl(path):
            doc = compact_unsw_doc(row, split)
            if not doc:
                continue
            sid = str(doc["labels"]["row_id"])
            lookup[f"{split}:{sid}"] = doc
            lookup[f"UNSW-{split.upper()}-{sid}"] = doc
            lookup[f"unsw-{split}-{sid}".upper()] = doc
            # Ambiguous bare numeric -> prefer train, then test if absent
            if sid not in lookup:
                lookup[sid] = doc
            n += 1
            if max_per_split and n >= max_per_split:
                break
            if n % 50000 == 0:
                print(f"  unsw {split} {n}", flush=True)
    return lookup


def build_id_index(docs: list[dict[str, Any]]) -> dict[str, list[str]]:
    index: dict[str, list[str]] = defaultdict(list)
    for doc in docs:
        for raw in doc.get("ids") or []:
            key = str(raw).upper()
            if doc["doc_id"] not in index[key]:
                index[key].append(doc["doc_id"])
        # also index title-ish
        labels = doc.get("labels") or {}
        for k in ("cve_id", "cwe_id", "test_name"):
            if labels.get(k):
                key = str(labels[k]).upper()
                if doc["doc_id"] not in index[key]:
                    index[key].append(doc["doc_id"])
        for tid in labels.get("technique_ids") or []:
            key = str(tid).upper()
            if doc["doc_id"] not in index[key]:
                index[key].append(doc["doc_id"])
    return dict(index)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    parser.add_argument("--max-nvd", type=int, default=None, help="Optional cap for smoke builds")
    parser.add_argument("--skip-cwe-mapping", action="store_true")
    parser.add_argument(
        "--unsw-mode",
        choices=["skip", "categories", "full"],
        default="categories",
        help="categories=aggregate+id sidecar; full=also emit per-row docs into documents.jsonl",
    )
    parser.add_argument("--max-unsw-per-split", type=int, default=None)
    parser.add_argument(
        "--append-unsw-only",
        action="store_true",
        help="Load existing documents/id_index and only rebuild UNSW sidecar + category docs",
    )
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    docs: list[dict[str, Any]] = []
    stats = {
        "nvd_cve": 0,
        "mitre_attack": 0,
        "owasp_benchmark": 0,
        "cwe": 0,
        "unsw_nb15_category": 0,
        "unsw_nb15_rows": 0,
        "skipped": 0,
        "missing_sources": [],
    }

    if args.append_unsw_only:
        docs_path = out / "documents.jsonl"
        if not docs_path.exists():
            raise SystemExit(f"--append-unsw-only requires existing {docs_path}")
        print(f"loading existing docs from {docs_path}", flush=True)
        for row in iter_jsonl(docs_path):
            if str(row.get("source") or "").startswith("unsw_nb15"):
                continue
            docs.append(row)
            src = row.get("source")
            if src in stats:
                stats[src] = stats.get(src, 0) + 1
    else:
        nvd_path = ROOT / "datasets/normalized/nvd_cve/nvd_cve.jsonl"
        if not nvd_path.exists():
            stats["missing_sources"].append(str(nvd_path))
        else:
            print(f"indexing NVD from {nvd_path}", flush=True)
            for i, row in enumerate(iter_jsonl(nvd_path), 1):
                doc = doc_from_nvd(row)
                if doc:
                    docs.append(doc)
                    stats["nvd_cve"] += 1
                else:
                    stats["skipped"] += 1
                if args.max_nvd and i >= args.max_nvd:
                    break
                if i % 50000 == 0:
                    print(f"  nvd {i}", flush=True)

        mitre_path = ROOT / "datasets/normalized/mitre_attack/mitre_attack_all.jsonl"
        if not mitre_path.exists():
            stats["missing_sources"].append(str(mitre_path))
        else:
            print(f"indexing MITRE attack-patterns from {mitre_path}", flush=True)
            for row in iter_jsonl(mitre_path):
                doc = doc_from_mitre_attack_pattern(row)
                if doc:
                    docs.append(doc)
                    stats["mitre_attack"] += 1

        owasp_path = ROOT / "datasets/normalized/owasp_benchmark/owasp_benchmark.jsonl"
        if not owasp_path.exists():
            stats["missing_sources"].append(str(owasp_path))
        else:
            print(f"indexing OWASP from {owasp_path}", flush=True)
            for row in iter_jsonl(owasp_path):
                doc = doc_from_owasp(row)
                if doc:
                    docs.append(doc)
                    stats["owasp_benchmark"] += 1

        if not args.skip_cwe_mapping:
            cwe_path = ROOT / "datasets/processed/cve_cwe_attack/cve_cwe_mapping.jsonl"
            if not cwe_path.exists():
                stats["missing_sources"].append(str(cwe_path))
            else:
                print(f"indexing unique CWEs from {cwe_path}", flush=True)
                cwe_docs = docs_from_cwe_mapping(cwe_path)
                docs.extend(cwe_docs)
                stats["cwe"] = len(cwe_docs)

    unsw_train = ROOT / "datasets/normalized/unsw_nb15/unsw_nb15_train.jsonl"
    unsw_test = ROOT / "datasets/normalized/unsw_nb15/unsw_nb15_test.jsonl"
    unsw_lookup: dict[str, dict[str, Any]] = {}
    if args.unsw_mode != "skip":
        if not unsw_train.exists() and not unsw_test.exists():
            stats["missing_sources"].append("datasets/normalized/unsw_nb15/")
        else:
            print("building UNSW category docs + id sidecar", flush=True)
            cat_docs = build_unsw_category_docs(unsw_train, unsw_test)
            docs.extend(cat_docs)
            stats["unsw_nb15_category"] = len(cat_docs)
            unsw_lookup = build_unsw_id_index(
                unsw_train,
                unsw_test,
                max_per_split=args.max_unsw_per_split,
            )
            # count unique row docs
            row_docs = {d["doc_id"]: d for d in unsw_lookup.values()}
            stats["unsw_nb15_rows"] = len(row_docs)
            if args.unsw_mode == "full":
                docs.extend(row_docs.values())

    # de-dupe by doc_id (last wins)
    by_id = {d["doc_id"]: d for d in docs}
    docs = list(by_id.values())
    print(f"total docs={len(docs)} stats={stats}", flush=True)

    docs_path = out / "documents.jsonl"
    with docs_path.open("w", encoding="utf-8") as handle:
        for doc in docs:
            handle.write(json.dumps(doc, ensure_ascii=False) + "\n")

    id_index = build_id_index(docs)
    # Merge UNSW sidecar ids into id_index for discovery (values still resolved via sidecar/docs)
    for key, doc in unsw_lookup.items():
        ku = key.upper() if not key.isdigit() else key
        id_index.setdefault(ku, [])
        if doc["doc_id"] not in id_index[ku]:
            id_index[ku].append(doc["doc_id"])
        # Ensure docs_by_id can find them: also write into a companion map file
    (out / "id_index.json").write_text(json.dumps(id_index), encoding="utf-8")
    (out / "unsw_id_index.json").write_text(json.dumps(unsw_lookup), encoding="utf-8")

    print("fitting TF-IDF on semantic docs...", flush=True)
    semantic_docs = [d for d in docs if d.get("semantic", True)]
    corpus = [d["text"] for d in semantic_docs]
    vectorizer = TfidfVectorizer(
        lowercase=True,
        ngram_range=(1, 2),
        min_df=1,
        max_df=0.95,
        max_features=250_000,
        token_pattern=r"(?u)\b[\w\-.]+\b",
    )
    matrix = vectorizer.fit_transform(corpus)
    with (out / "tfidf.pkl").open("wb") as handle:
        pickle.dump(
            {
                "vectorizer": vectorizer,
                "matrix": matrix,
                "doc_ids": [d["doc_id"] for d in semantic_docs],
            },
            handle,
            protocol=pickle.HIGHEST_PROTOCOL,
        )

    # Data availability notes (never invent missing catalogs)
    availability = {
        "nvd_cve": (ROOT / "datasets/normalized/nvd_cve/nvd_cve.jsonl").exists(),
        "mitre_attack": (ROOT / "datasets/normalized/mitre_attack/mitre_attack_all.jsonl").exists(),
        "owasp_benchmark": (ROOT / "datasets/normalized/owasp_benchmark/owasp_benchmark.jsonl").exists(),
        "unsw_nb15_train": unsw_train.exists(),
        "unsw_nb15_test": unsw_test.exists(),
        "cwe_standalone_catalog": False,
        "cwe_from_cve_mapping": (ROOT / "datasets/processed/cve_cwe_attack/cve_cwe_mapping.jsonl").exists(),
        "notes": [
            "No standalone normalized CWE catalog is present; CWE docs are derived from cve_cwe_mapping.",
            "UNSW per-row evidence is served via unsw_id_index.json exact lookup by default.",
        ],
    }

    manifest = {
        "built_at_utc": utc_now(),
        "schema_version": "rag_index_v1.1.0",
        "out_dir": str(out),
        "n_documents": len(docs),
        "n_id_keys": len(id_index),
        "n_unsw_lookup_keys": len(unsw_lookup),
        "stats": stats,
        "availability": availability,
        "sources": {
            "nvd_cve": "datasets/normalized/nvd_cve/nvd_cve.jsonl",
            "mitre_attack": "datasets/normalized/mitre_attack/mitre_attack_all.jsonl",
            "owasp_benchmark": "datasets/normalized/owasp_benchmark/owasp_benchmark.jsonl",
            "cwe": "datasets/processed/cve_cwe_attack/cve_cwe_mapping.jsonl",
            "unsw_nb15_train": "datasets/normalized/unsw_nb15/unsw_nb15_train.jsonl",
            "unsw_nb15_test": "datasets/normalized/unsw_nb15/unsw_nb15_test.jsonl",
        },
        "files": {
            "documents": "documents.jsonl",
            "id_index": "id_index.json",
            "unsw_id_index": "unsw_id_index.json",
            "tfidf": "tfidf.pkl",
        },
        "unsw_mode": args.unsw_mode,
        "read_only": True,
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2), flush=True)


if __name__ == "__main__":
    main()
