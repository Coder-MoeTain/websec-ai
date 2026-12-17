"""Live tool registry — every call hits real WebSec-AI handlers (no fabricated stdout)."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any, Callable

from research.agent.schemas import ToolCall, ToolName

ROOT = Path(__file__).resolve().parents[2]


def _hash_payload(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _redact_mapping(data: dict[str, Any], *, max_str: int = 400) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in data.items():
        lk = str(key).lower()
        if any(s in lk for s in ("token", "password", "secret", "authorization", "cookie")):
            out[key] = "[redacted]"
        elif isinstance(value, str):
            out[key] = value[:max_str]
        elif isinstance(value, (int, float, bool)) or value is None:
            out[key] = value
        elif isinstance(value, list):
            out[key] = value[:20]
        elif isinstance(value, dict):
            out[key] = _redact_mapping(value, max_str=max_str)
        else:
            out[key] = str(value)[:max_str]
    return out


def _wrap(tool: ToolName, arguments: dict[str, Any], fn: Callable[[], Any]) -> ToolCall:
    started = time.perf_counter()
    req = _redact_mapping(arguments)
    try:
        result = fn()
        duration = (time.perf_counter() - started) * 1000.0
        if isinstance(result, dict):
            response = _redact_mapping(result)
        else:
            response = {"result": str(result)[:800]}
        return ToolCall(
            tool=tool,
            arguments=arguments,
            outcome="success",
            execution_verified=True,
            simulated_tool_output=False,
            request_redacted=req,
            response_redacted=response,
            raw_hash_sha256=_hash_payload({"request": arguments, "response": result}),
            duration_ms=round(duration, 2),
        )
    except Exception as exc:  # noqa: BLE001 — tool failures are labeled outcomes
        duration = (time.perf_counter() - started) * 1000.0
        return ToolCall(
            tool=tool,
            arguments=arguments,
            outcome="failure",
            execution_verified=True,
            simulated_tool_output=False,
            request_redacted=req,
            response_redacted={"error": type(exc).__name__, "message": str(exc)[:400]},
            raw_hash_sha256=_hash_payload({"request": arguments, "error": str(exc)}),
            error=f"{type(exc).__name__}: {exc}"[:400],
            duration_ms=round(duration, 2),
        )


def tool_rag_retrieve(query: str, *, top_k: int = 5, sources: list[str] | None = None) -> ToolCall:
    from research.rag.retrieve import CyberRetriever

    index = ROOT / "datasets" / "retrieval" / "cyber_kb_v1"
    args = {"query": query, "top_k": top_k, "sources": sources}

    def _run() -> dict[str, Any]:
        retriever = CyberRetriever(index)
        docs = retriever.retrieve(query, top_k=top_k, sources=sources)
        return {
            "n_hits": len(docs),
            "docs": [
                {
                    "doc_id": d.get("doc_id"),
                    "source": d.get("source"),
                    "match": d.get("match"),
                    "labels": d.get("labels"),
                    "score": d.get("score"),
                }
                for d in docs
            ],
        }

    return _wrap("rag_retrieve", args, _run)


def tool_rag_query(query: str, *, generate: bool = False) -> ToolCall:
    from research.rag.pipeline import run_rag

    args = {"query": query, "generate": generate}

    def _run() -> dict[str, Any]:
        response = run_rag(query, generate=generate)
        return response.model_dump()

    return _wrap("rag_query", args, _run)


def tool_platform_status() -> ToolCall:
    from src.web.services import status_payload

    return _wrap("platform_status", {}, status_payload)


def tool_dataset_summary() -> ToolCall:
    from src.web.services import dataset_summary

    return _wrap("dataset_summary", {}, dataset_summary)


def tool_evaluate_threshold() -> ToolCall:
    from src.paths import REPORTS_DIR

    path = REPORTS_DIR / "threshold_calibration.json"

    def _run() -> dict[str, Any]:
        if not path.is_file():
            raise FileNotFoundError(f"Missing {path.name}")
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            raw = dict(raw)
            raw.pop("checkpoint", None)
        return {"calibration": raw, "path": str(path.name)}

    return _wrap("evaluate_threshold", {}, _run)


def tool_research_dataset_audit(*, run: bool = False) -> ToolCall:
    from src.paths import DATASETS_DIR

    args = {"run": run}

    def _run() -> dict[str, Any]:
        path = DATASETS_DIR / "reports" / "dataset_full_audit.json"
        if run:
            from src.dataset.research_audit import run_full_audit

            report = run_full_audit()
            return {
                "ok": True,
                "overall": report.get("overall"),
                "outputs": report.get("outputs"),
            }
        if not path.is_file():
            raise FileNotFoundError("dataset_full_audit.json not found; pass run=true to generate")
        return json.loads(path.read_text(encoding="utf-8"))

    return _wrap("research_dataset_audit", args, _run)


def tool_passive_job_status(job_id: str) -> ToolCall:
    args = {"job_id": job_id}

    def _run() -> dict[str, Any]:
        from src.pilot.passive_cli import store
        from src.web.redact import redact_absolute_paths

        job = store().get(job_id)
        if job is None:
            raise LookupError(f"Assessment job not found: {job_id}")
        return redact_absolute_paths(job)

    return _wrap("passive_job_status", args, _run)


def tool_passive_assessment_upload(
    evidence: bytes | str | dict[str, Any],
    *,
    kind: str = "assessment",
    actor: str = "agent:tool",
) -> ToolCall:
    if isinstance(evidence, dict):
        raw = json.dumps(evidence).encode("utf-8")
    elif isinstance(evidence, str):
        raw = evidence.encode("utf-8")
    else:
        raw = evidence
    args = {"kind": kind, "bytes": len(raw), "actor": actor}

    def _run() -> dict[str, Any]:
        from src.pilot.passive import prepare_capture
        from src.pilot.passive_cli import store

        normalized = prepare_capture(raw, kind)  # type: ignore[arg-type]
        return store().submit(normalized, actor)

    return _wrap("passive_assessment_upload", args, _run)


def tool_code_detect(source_code: str, *, device: str = "cpu") -> ToolCall:
    args = {"source_code": source_code[:200], "device": device, "n_chars": len(source_code)}

    def _run() -> dict[str, Any]:
        from src.config import load_config
        from src.device import detect_device
        from src.model.inference import load_for_inference, predict_label
        from src.training.checkpoint_verify import verify_checkpoint
        from src.training.lineage import resolve_detection_threshold
        from src.web.services import detect_checkpoint_choice

        if not (source_code or "").strip():
            raise ValueError("source_code is required")
        choice = detect_checkpoint_choice()
        if choice["mode"] == "unavailable" or not choice.get("checkpoint"):
            raise RuntimeError("No usable fine-tuned checkpoint is available")
        verification = verify_checkpoint(choice["checkpoint"])
        if not verification.get("ok"):
            raise RuntimeError("Checkpoint failed verification")
        device_info = detect_device(device or "auto")
        device_name = device_info["device"]
        config = load_config()
        max_length = int(
            verification.get("max_sequence_length")
            or (config.get("training") or {}).get("max_sequence_length")
            or 256
        )
        checkpoint_sha = verification.get("sha256") or (verification.get("identity") or {}).get("sha256")
        if not checkpoint_sha:
            raise RuntimeError("Checkpoint has no verified identity")
        binding = resolve_detection_threshold(
            checkpoint_sha256=str(checkpoint_sha),
            config=config,
            checkpoint=choice["checkpoint"],
        )
        if not binding.get("accepted"):
            raise RuntimeError("Threshold binding rejected for checkpoint")
        threshold = float(binding["threshold"])
        model, tokenizer, _pooling = load_for_inference(
            choice["base_dir"],
            device_name,
            checkpoint=choice["checkpoint"],
            expected_sha256=str(checkpoint_sha),
        )
        prediction = predict_label(
            model,
            tokenizer,
            source_code,
            device_name,
            max_length=max_length,
            threshold=threshold,
        )
        return {
            "prediction": prediction,
            "threshold": threshold,
            "checkpoint": str(choice.get("checkpoint")),
            "device": device_name,
        }

    return _wrap("code_detect", args, _run)


TOOL_HANDLERS: dict[ToolName, Callable[..., ToolCall]] = {
    "rag_retrieve": tool_rag_retrieve,  # type: ignore[dict-item]
    "rag_query": tool_rag_query,  # type: ignore[dict-item]
    "code_detect": tool_code_detect,  # type: ignore[dict-item]
    "platform_status": tool_platform_status,
    "dataset_summary": tool_dataset_summary,
    "passive_job_status": tool_passive_job_status,  # type: ignore[dict-item]
    "passive_assessment_upload": tool_passive_assessment_upload,  # type: ignore[dict-item]
    "evaluate_threshold": tool_evaluate_threshold,
    "research_dataset_audit": tool_research_dataset_audit,  # type: ignore[dict-item]
}


def list_tools() -> list[str]:
    return sorted(TOOL_HANDLERS.keys())
