"""Normalize live tool payloads into observation normalized_data (Task 7.2)."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from research.observation_layer_v1.schemas import ObservationType


def request_hash(arguments: dict[str, Any]) -> str:
    raw = json.dumps(arguments, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def normalize_tool_result(tool_id: str, payload: dict[str, Any]) -> tuple[ObservationType, dict[str, Any], str, list[str]]:
    """Return observation_type, normalized_data, summary, limitations."""
    limitations: list[str] = []
    if tool_id == "rag_retrieve":
        docs = payload.get("docs") or []
        hits = []
        for d in docs:
            if not isinstance(d, dict):
                continue
            hits.append(
                {
                    "doc_id": d.get("doc_id"),
                    "source": d.get("source"),
                    "match": d.get("match"),
                    "score": d.get("score"),
                    "labels": d.get("labels") if isinstance(d.get("labels"), dict) else {},
                    "text_available_in_artifact": "text" in d,
                }
            )
        nd = {
            "query": payload.get("query"),
            "n_hits": payload.get("n_hits", len(hits)),
            "index_id": payload.get("index_id", "cyber_kb_v1"),
            "hits": hits,
        }
        return "knowledge_hit_set", nd, f"Retrieved {nd['n_hits']} document(s).", [
            "normalized_omits_passage_text_use_artifact"
        ]

    if tool_id == "rag_query":
        evidence = payload.get("evidence") or []
        ids = []
        for e in evidence:
            if isinstance(e, dict) and e.get("doc_id"):
                ids.append(e.get("doc_id"))
        nd = {
            "verification_status": payload.get("verification_status"),
            "confidence_basis": payload.get("confidence_basis"),
            "evidence_doc_ids": ids[:50],
            "answer_preview": str(payload.get("answer") or "")[:240],
            "schema_version": payload.get("schema_version"),
        }
        return "knowledge_answer", nd, f"RAG query verification={nd.get('verification_status')}", [
            "full_answer_and_evidence_in_artifact"
        ]

    if tool_id == "code_detect":
        pred = payload.get("prediction") if isinstance(payload.get("prediction"), dict) else {}
        nd = {
            "label": pred.get("label"),
            "probabilities": pred.get("probabilities"),
            "threshold": payload.get("threshold"),
            "checkpoint": str(payload.get("checkpoint") or "")[:200],
            "device": payload.get("device"),
            "source_code_chars": payload.get("n_chars") or payload.get("source_code_chars"),
        }
        return "code_classification", nd, f"code_detect label={nd.get('label')!r}", limitations

    if tool_id == "platform_status":
        nd = {
            "keys": sorted(payload.keys())[:40],
            "snapshot": {k: payload.get(k) for k in list(payload.keys())[:15]},
        }
        return "platform_snapshot", nd, "Platform status snapshot captured.", ["full_payload_in_artifact"]

    if tool_id == "dataset_summary":
        nd = {
            "validated_records": payload.get("validated_records"),
            "keys": sorted(payload.keys())[:40],
        }
        return "dataset_summary", nd, f"dataset_summary validated_records={nd.get('validated_records')}", []

    if tool_id == "evaluate_threshold":
        nd = {
            "path": payload.get("path"),
            "calibration_keys": sorted((payload.get("calibration") or {}).keys())
            if isinstance(payload.get("calibration"), dict)
            else [],
        }
        return "threshold_calibration", nd, "Threshold calibration captured.", []

    if tool_id == "research_dataset_audit":
        nd = {
            "overall": payload.get("overall"),
            "ok": payload.get("ok"),
            "keys": sorted(payload.keys())[:40],
        }
        return "audit_result", nd, f"dataset audit overall={nd.get('overall')}", []

    if tool_id == "passive_job_status":
        nd = {
            "job_id": payload.get("id") or payload.get("job_id"),
            "status": payload.get("status"),
            "kind": payload.get("kind"),
        }
        return "passive_job_event", nd, f"passive job status={nd.get('status')}", ["full_job_in_artifact"]

    if tool_id == "passive_assessment_upload":
        nd = {
            "job_id": payload.get("id") or payload.get("job_id"),
            "status": payload.get("status"),
            "kind": payload.get("kind"),
        }
        return "passive_job_event", nd, f"passive upload job={nd.get('job_id')}", []

    return "generic_tool_result", {"keys": sorted(payload.keys())[:50]}, f"Captured {tool_id}", [
        "generic_normalization"
    ]


def dumps_raw(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
