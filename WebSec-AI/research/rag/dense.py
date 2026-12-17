"""Dense retrieval helpers (TruncatedSVD over TF-IDF; optional sentence-transformers)."""

from __future__ import annotations

import json
import pickle
from pathlib import Path
from typing import Any

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INDEX = ROOT / "datasets" / "retrieval" / "cyber_kb_v1"


def build_dense_svd(
    index_dir: Path | str = DEFAULT_INDEX,
    *,
    n_components: int = 256,
    random_state: int = 42,
) -> dict[str, Any]:
    """Fit TruncatedSVD on existing TF-IDF matrix → dense.npz + dense_meta.json."""
    from sklearn.decomposition import TruncatedSVD

    index_dir = Path(index_dir)
    with (index_dir / "tfidf.pkl").open("rb") as handle:
        blob = pickle.load(handle)
    matrix = blob["matrix"]
    doc_ids = blob["doc_ids"]
    n_comp = min(n_components, max(2, matrix.shape[1] - 1), matrix.shape[0] - 1)
    svd = TruncatedSVD(n_components=n_comp, random_state=random_state)
    dense = svd.fit_transform(matrix).astype(np.float32)
    # L2 normalize for cosine via dot product
    norms = np.linalg.norm(dense, axis=1, keepdims=True)
    norms[norms == 0] = 1.0
    dense = dense / norms
    np.savez_compressed(index_dir / "dense.npz", vectors=dense, doc_ids=np.array(doc_ids, dtype=object))
    with (index_dir / "dense_svd.pkl").open("wb") as handle:
        pickle.dump({"svd": svd, "n_components": n_comp}, handle, protocol=pickle.HIGHEST_PROTOCOL)
    meta = {
        "method": "truncated_svd_tfidf",
        "n_components": n_comp,
        "n_docs": int(dense.shape[0]),
        "explained_variance_ratio_sum": float(svd.explained_variance_ratio_.sum()),
        "random_state": random_state,
    }
    (index_dir / "dense_meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return meta


class DenseIndex:
    def __init__(self, index_dir: Path | str = DEFAULT_INDEX):
        self.index_dir = Path(index_dir)
        path = self.index_dir / "dense.npz"
        if not path.exists():
            self.available = False
            self.vectors = None
            self.doc_ids: list[str] = []
            self.svd = None
            self.meta = {}
            return
        blob = np.load(path, allow_pickle=True)
        self.vectors = blob["vectors"]
        self.doc_ids = [str(x) for x in blob["doc_ids"].tolist()]
        svd_path = self.index_dir / "dense_svd.pkl"
        with svd_path.open("rb") as handle:
            svd_blob = pickle.load(handle)
        self.svd = svd_blob["svd"]
        meta_path = self.index_dir / "dense_meta.json"
        self.meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
        self.available = True

    def query_vector(self, tfidf_row) -> np.ndarray | None:
        if not self.available or self.svd is None:
            return None
        vec = self.svd.transform(tfidf_row).astype(np.float32)
        norm = np.linalg.norm(vec)
        if norm > 0:
            vec = vec / norm
        return vec

    def search(self, query_vec: np.ndarray, top_k: int = 5) -> list[tuple[str, float]]:
        if not self.available or self.vectors is None or query_vec is None:
            return []
        scores = self.vectors @ query_vec.ravel()
        k = min(top_k, scores.size)
        idx = np.argpartition(scores, -k)[-k:]
        idx = idx[np.argsort(scores[idx])[::-1]]
        return [(self.doc_ids[i], float(scores[i])) for i in idx if scores[i] > 0]


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Build dense SVD index from TF-IDF")
    parser.add_argument("--index", default=str(DEFAULT_INDEX))
    parser.add_argument("--n-components", type=int, default=256)
    args = parser.parse_args()
    meta = build_dense_svd(args.index, n_components=args.n_components)
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
