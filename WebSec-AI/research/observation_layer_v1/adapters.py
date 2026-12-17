"""Research adapters: capture complete live tool outputs into Observation Layer.

Does NOT modify TOOL_HANDLERS or default run_agent behavior.
Scanner mocks are not activated.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from research.observation_layer_v1.dual_write import DualWriteCoordinator
from research.observation_layer_v1.normalize import dumps_raw, normalize_tool_result, request_hash
from research.observation_layer_v1.schemas import DualWriteReceipt, DualWriteRequest, Provenance, ExecutionStatus

LIVE_CAPTURE_TOOLS = frozenset(
    {
        "rag_retrieve",
        "rag_query",
        "code_detect",
        "platform_status",
        "dataset_summary",
        "evaluate_threshold",
        "research_dataset_audit",
        "passive_job_status",
        "passive_assessment_upload",
    }
)

ROOT = Path(__file__).resolve().parents[2]


def _run_rag_retrieve(arguments: dict[str, Any]) -> dict[str, Any]:
    from research.rag.retrieve import CyberRetriever

    query = str(arguments.get("query") or "")
    top_k = int(arguments.get("top_k") or 5)
    sources = arguments.get("sources")
    retriever = CyberRetriever(ROOT / "datasets" / "retrieval" / "cyber_kb_v1")
    docs = retriever.retrieve(query, top_k=top_k, sources=sources)
    # Preserve FULL docs including text for the artifact (unlike tools.tool_rag_retrieve).
    return {
        "query": query,
        "n_hits": len(docs),
        "index_id": "cyber_kb_v1",
        "docs": docs,
    }


def _run_rag_query(arguments: dict[str, Any]) -> dict[str, Any]:
    from research.rag.pipeline import run_rag

    response = run_rag(str(arguments.get("query") or ""), generate=bool(arguments.get("generate")))
    return response.model_dump()


def _run_platform_status(_arguments: dict[str, Any]) -> dict[str, Any]:
    from src.web.services import status_payload

    return status_payload()


def _run_dataset_summary(_arguments: dict[str, Any]) -> dict[str, Any]:
    from src.web.services import dataset_summary

    return dataset_summary()


def _run_evaluate_threshold(_arguments: dict[str, Any]) -> dict[str, Any]:
    import json

    from src.paths import REPORTS_DIR

    path = REPORTS_DIR / "threshold_calibration.json"
    if not path.is_file():
        raise FileNotFoundError(f"Missing {path.name}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        raw = dict(raw)
        raw.pop("checkpoint", None)
    return {"calibration": raw, "path": str(path.name)}


def _run_research_dataset_audit(arguments: dict[str, Any]) -> dict[str, Any]:
    import json

    from src.paths import DATASETS_DIR

    run = bool(arguments.get("run"))
    path = DATASETS_DIR / "reports" / "dataset_full_audit.json"
    if run:
        from src.dataset.research_audit import run_full_audit

        report = run_full_audit()
        return {"ok": True, "overall": report.get("overall"), "outputs": report.get("outputs")}
    if not path.is_file():
        raise FileNotFoundError("dataset_full_audit.json not found; pass run=true to generate")
    return json.loads(path.read_text(encoding="utf-8"))


def _run_passive_job_status(arguments: dict[str, Any]) -> dict[str, Any]:
    from src.pilot.passive_cli import store
    from src.web.redact import redact_absolute_paths

    job_id = str(arguments.get("job_id") or "")
    job = store().get(job_id)
    if job is None:
        raise LookupError(f"Assessment job not found: {job_id}")
    return redact_absolute_paths(job)


def _run_passive_assessment_upload(arguments: dict[str, Any]) -> dict[str, Any]:
    from src.pilot.passive import prepare_capture
    from src.pilot.passive_cli import store

    evidence = arguments.get("evidence")
    kind = str(arguments.get("kind") or "assessment")
    actor = str(arguments.get("actor") or "agent:observation_layer")
    if isinstance(evidence, dict):
        import json as _json

        raw = _json.dumps(evidence).encode("utf-8")
    elif isinstance(evidence, str):
        raw = evidence.encode("utf-8")
    elif isinstance(evidence, (bytes, bytearray)):
        raw = bytes(evidence)
    else:
        raise TypeError("evidence must be dict|str|bytes")
    normalized = prepare_capture(raw, kind)  # type: ignore[arg-type]
    return store().submit(normalized, actor)


def _run_code_detect(arguments: dict[str, Any]) -> dict[str, Any]:
    # Reuse live tool handler internals via tool_code_detect then prefer full result
    # through a local re-implementation that returns full prediction (same as tools.py).
    from research.agent.tools import tool_code_detect

    source_code = str(arguments.get("source_code") or "")
    device = str(arguments.get("device") or "cpu")
    tc = tool_code_detect(source_code, device=device)
    if tc.outcome != "success":
        raise RuntimeError(tc.error or "code_detect_failed")
    # response_redacted may truncate; rebuild minimal full-ish payload from redacted + args
    payload = dict(tc.response_redacted or {})
    payload["n_chars"] = len(source_code)
    payload["source_code_hash"] = __import__("hashlib").sha256(source_code.encode("utf-8")).hexdigest()
    return payload


_RUNNERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "rag_retrieve": _run_rag_retrieve,
    "rag_query": _run_rag_query,
    "code_detect": _run_code_detect,
    "platform_status": _run_platform_status,
    "dataset_summary": _run_dataset_summary,
    "evaluate_threshold": _run_evaluate_threshold,
    "research_dataset_audit": _run_research_dataset_audit,
    "passive_job_status": _run_passive_job_status,
    "passive_assessment_upload": _run_passive_assessment_upload,
}


def capture_payload(
    *,
    tool_id: str,
    assessment_id: str,
    payload: dict[str, Any],
    arguments: dict[str, Any] | None = None,
    coordinator: DualWriteCoordinator | None = None,
    execution_id: str | None = None,
    execution_status: ExecutionStatus = ExecutionStatus.COMPLETED,
    errors: list[str] | None = None,
) -> DualWriteReceipt:
    if tool_id not in LIVE_CAPTURE_TOOLS:
        raise ValueError(f"tool_not_in_live_capture_set:{tool_id}")
    coord = coordinator or DualWriteCoordinator()
    args = arguments or {}
    obs_type, normalized, summary, limitations = normalize_tool_result(tool_id, payload)
    raw = dumps_raw(payload)
    req = DualWriteRequest(
        assessment_id=assessment_id,
        execution_id=execution_id,
        tool_id=tool_id,
        observation_type=obs_type,
        normalized_data=normalized,
        raw_bytes=raw,
        media_type="application/json",
        execution_status=execution_status,
        provenance=Provenance(
            producer=f"research.observation_layer_v1.adapters.{tool_id}",
            sources=[{"type": "live_tool", "tool_id": tool_id}],
            request_hash=request_hash(args),
        ),
        confidence=0.5,
        errors=list(errors or []),
        limitations=limitations,
        summary=summary,
        is_mock=False,
        is_rag_derived=tool_id.startswith("rag_"),
    )
    return coord.dual_write(req)


def run_and_capture(
    tool_id: str,
    arguments: dict[str, Any] | None = None,
    *,
    assessment_id: str,
    coordinator: DualWriteCoordinator | None = None,
) -> tuple[dict[str, Any], DualWriteReceipt]:
    """Execute a live research adapter runner and dual-write the complete payload."""
    if tool_id not in _RUNNERS:
        raise ValueError(f"unsupported_or_blocked_tool:{tool_id}")
    # Hard deny scanners
    blocked = {"nmap_scan", "zap_passive_or_active", "nikto_scan", "nuclei_scan", "lynis_audit", "prowler_scan"}
    if tool_id in blocked:
        raise PermissionError(f"scanner_capture_forbidden:{tool_id}")
    args = dict(arguments or {})
    try:
        payload = _RUNNERS[tool_id](args)
        receipt = capture_payload(
            tool_id=tool_id,
            assessment_id=assessment_id,
            payload=payload,
            arguments=args,
            coordinator=coordinator,
        )
        return payload, receipt
    except Exception as exc:  # noqa: BLE001
        coord = coordinator or DualWriteCoordinator()
        err_payload = {"error": type(exc).__name__, "message": str(exc)[:2000]}
        receipt = capture_payload(
            tool_id=tool_id,
            assessment_id=assessment_id,
            payload=err_payload,
            arguments=args,
            coordinator=coord,
            execution_status=ExecutionStatus.FAILED,
            errors=[f"{type(exc).__name__}: {exc}"],
        )
        return err_payload, receipt
