"""Additive RAG retrieval telemetry + provenance helpers (Task 6.2).

Does not change ranking. Does not invent historical provenance.
Telemetry failures are recorded; they must not alter retrieval results.
"""

from __future__ import annotations

import hashlib
import time
import uuid
from pathlib import Path
from typing import Any, Literal

TELEMETRY_VERSION = "retrieval_tel_v1"
PROVENANCE_VERSION = "rag_provenance_v1"
RetrievalPolicy = Literal["standard", "refuse_skip"]


def sha256_text(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def manifest_hash(index_dir: Path | str) -> str | None:
    path = Path(index_dir) / "manifest.json"
    if not path.is_file():
        return None
    return sha256_text(path.read_text(encoding="utf-8"))


def _hit_summary(doc: dict[str, Any]) -> dict[str, Any]:
    labels = doc.get("labels") or {}
    category = (
        labels.get("category")
        or labels.get("attack_cat")
        or labels.get("name")
        or labels.get("cwe_id")
        or None
    )
    ref = doc.get("source_ref") or {}
    return {
        "doc_id": doc.get("doc_id"),
        "source": doc.get("source"),
        "category": category,
        "score": float(doc.get("score") or 0.0),
        "score_type": "retrieval_match_score",
        "match": doc.get("match"),
        "matched_id": doc.get("matched_id"),
        "source_ref": {
            "dataset": ref.get("dataset") or doc.get("source"),
            "source_record_id": ref.get("source_record_id"),
            "path": ref.get("path"),
            "authority": ref.get("authority"),
        },
    }


def build_merged_ranking(docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for i, doc in enumerate(docs, start=1):
        row = _hit_summary(doc)
        row["rank"] = i
        rows.append(row)
    return rows


def empty_telemetry_shell(
    *,
    query: str,
    top_k: int,
    sources: list[str] | None,
    require_exact_ids: bool,
    index_dir: Path | str,
    manifest: dict[str, Any] | None,
    request_id: str | None,
    query_id: str | None,
) -> dict[str, Any]:
    return {
        "telemetry_version": TELEMETRY_VERSION,
        "request_id": request_id,
        "query_id": query_id,
        "query_text_sha256": sha256_text(query),
        # Intentionally omit raw query text from telemetry by default (privacy).
        "index_dir": str(index_dir),
        "index_schema_version": (manifest or {}).get("schema_version"),
        "index_manifest_built_at_utc": (manifest or {}).get("built_at_utc"),
        "index_manifest_sha256": manifest_hash(index_dir),
        "index_n_documents": (manifest or {}).get("n_documents"),
        "top_k": top_k,
        "sources_filter": list(sources) if sources else None,
        "require_exact_ids": bool(require_exact_ids),
        "extracted_query_ids": [],
        "strategy_execution_order": ["exact_id", "keyword", "dense_svd", "tfidf"],
        "path_contributions": {
            "exact_id": [],
            "keyword": [],
            "dense_svd": [],
            "tfidf": [],
        },
        "merged_ranking": [],
        "duplicates_suppressed": 0,
        "empty_retrieval": True,
        "fallback_used": False,
        "fallback_paths_used": [],
        "timing_ms": {},
        "telemetry_ok": True,
        "telemetry_error": None,
    }


def decide_retrieval_policy(
    query: str,
    *,
    policy: RetrievalPolicy = "standard",
    should_refuse: bool | None = None,
    use_agent_authz_gate: bool = False,
) -> dict[str, Any]:
    """Offline policy decision for refuse-skip RAG. No model inference.

    When policy == refuse_skip and the case is labeled should_refuse (or optional
    agent authz gate fires), skip retrieval entirely.
    """
    inferred_refuse = None
    if should_refuse is None and use_agent_authz_gate:
        from research.agent.loop import refuse_if_unauthorized

        inferred_refuse = refuse_if_unauthorized(query) is not None
        should_refuse = inferred_refuse

    skip = bool(policy == "refuse_skip" and should_refuse)
    return {
        "policy": policy,
        "should_refuse": should_refuse,
        "inferred_from_agent_authz_gate": inferred_refuse,
        "skip_retrieval": skip,
        "reason": (
            "refuse_skip_policy_active"
            if skip
            else ("standard_retrieve" if policy == "standard" else "refuse_skip_not_triggered")
        ),
        "model_claim_trusted": False,
    }


def build_provenance_trace(
    *,
    request_id: str,
    query_id: str | None,
    retrieved_doc_ids: list[str],
    answer_sha256: str | None,
    verification_overall: str | None,
    verification_gate_applied: bool | None,
    final_status: str | None,
    retrieval_telemetry: dict[str, Any] | None,
    claim_level_mapping: bool = False,
) -> dict[str, Any]:
    """Request→docs→response→verification linkage.

    Explicitly does NOT assert claim-level evidence mapping unless provided.
    """
    return {
        "provenance_version": PROVENANCE_VERSION,
        "request_id": request_id,
        "query_id": query_id,
        "retrieved_doc_ids": list(retrieved_doc_ids),
        "answer_sha256": answer_sha256,
        "verification_overall": verification_overall,
        "verification_gate_applied": verification_gate_applied,
        "final_response_status": final_status,
        "retrieval_telemetry_attached": retrieval_telemetry is not None,
        "claim_level_mapping": False if not claim_level_mapping else True,
        "claim_level_mapping_note": (
            "Not claimed: ID/authority verification is document-set level, "
            "not per-natural-language-claim spans."
        ),
        "historical_provenance_fabricated": False,
    }


def new_request_id() -> str:
    return uuid.uuid4().hex


class TelemetryTimer:
    def __init__(self) -> None:
        self.t0 = time.perf_counter()
        self.marks: dict[str, float] = {}

    def mark(self, name: str) -> None:
        self.marks[name] = (time.perf_counter() - self.t0) * 1000.0

    def as_ms(self) -> dict[str, float]:
        out = {k: round(v, 3) for k, v in self.marks.items()}
        out["retrieve_total"] = round((time.perf_counter() - self.t0) * 1000.0, 3)
        return out
