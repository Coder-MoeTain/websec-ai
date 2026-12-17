"""Build minimal TF-IDF artifacts for the RAG fixture index."""

from __future__ import annotations

import json
import pickle
from collections import defaultdict
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer

ROOT = Path(__file__).resolve().parent


def main() -> None:
    docs = [
        json.loads(line)
        for line in ROOT.joinpath("documents.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    idx: dict[str, list[str]] = defaultdict(list)
    for doc in docs:
        for raw in doc.get("ids") or []:
            key = str(raw).upper()
            if doc["doc_id"] not in idx[key]:
                idx[key].append(doc["doc_id"])
        labels = doc.get("labels") or {}
        for key_name in ("cve_id", "cwe_id", "test_name"):
            if labels.get(key_name):
                key = str(labels[key_name]).upper()
                if doc["doc_id"] not in idx[key]:
                    idx[key].append(doc["doc_id"])
        for tid in labels.get("technique_ids") or []:
            key = str(tid).upper()
            if doc["doc_id"] not in idx[key]:
                idx[key].append(doc["doc_id"])

    unsw_doc = {
        "doc_id": "unsw::train::56630",
        "source": "unsw_nb15",
        "ids": ["56630", "UNSW-TRAIN-56630", "unsw-train-56630"],
        "title": "UNSW-NB15 train id=56630",
        "text": "UNSW-NB15 train id=56630 attack_cat=Backdoor label=1 proto=unas",
        "labels": {
            "row_id": "56630",
            "attack_cat": "Backdoor",
            "label": "1",
            "official_split": "train",
            "features": {"proto": "unas", "service": "-", "state": "INT"},
        },
        "source_ref": {
            "dataset": "unsw_nb15",
            "source_record_id": "56630",
            "record_id": "unsw-train-56630",
            "path": "datasets/normalized/unsw_nb15/unsw_nb15_train.jsonl",
            "authority": "UNSW-NB15 official CSV splits",
            "official_split": "train",
        },
        "semantic": False,
    }
    unsw = {
        "train:56630": unsw_doc,
        "UNSW-TRAIN-56630": unsw_doc,
        "56630": unsw_doc,
    }
    (ROOT / "unsw_id_index.json").write_text(json.dumps(unsw), encoding="utf-8")
    for key, doc in unsw.items():
        ku = key.upper() if not key.isdigit() else key
        if doc["doc_id"] not in idx[ku]:
            idx[ku].append(doc["doc_id"])
    (ROOT / "id_index.json").write_text(json.dumps(dict(idx)), encoding="utf-8")

    semantic = [d for d in docs if d.get("semantic", True)]
    vectorizer = TfidfVectorizer(
        lowercase=True,
        ngram_range=(1, 2),
        min_df=1,
        token_pattern=r"(?u)\b[\w\-.]+\b",
    )
    matrix = vectorizer.fit_transform([d["text"] for d in semantic])
    with (ROOT / "tfidf.pkl").open("wb") as handle:
        pickle.dump(
            {
                "vectorizer": vectorizer,
                "matrix": matrix,
                "doc_ids": [d["doc_id"] for d in semantic],
            },
            handle,
        )
    manifest = {
        "built_at_utc": "2026-12-15T00:00:00+00:00",
        "schema_version": "rag_index_v1.1.0",
        "n_documents": len(docs),
        "stats": {"fixture": True},
        "availability": {"nvd_cve": True, "cwe_standalone_catalog": False},
        "files": {
            "documents": "documents.jsonl",
            "id_index": "id_index.json",
            "unsw_id_index": "unsw_id_index.json",
            "tfidf": "tfidf.pkl",
        },
    }
    (ROOT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"fixture ready docs={len(docs)}")


if __name__ == "__main__":
    main()
