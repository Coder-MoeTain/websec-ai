"""Source-snippet prediction records for the staging pilot.

The classifier is supplied by the caller. This module never loads weights,
and it refuses URLs, HTTP responses, and DAST reports.
"""

from __future__ import annotations

from collections.abc import Callable
from math import isfinite
from typing import Any

from src.constants import LANGUAGES

Predictor = Callable[[str, str], dict[str, Any]]
SUPPORTED_LANGUAGES = set(LANGUAGES)


def classify_snippets(
    snippets: list[dict[str, Any]],
    *,
    model_version: str | None,
    checkpoint_sha256: str | None,
    classification_threshold: float | None,
    predictor: Predictor | None,
    batch_size: int | None = None,
) -> dict[str, Any]:
    identity_errors = _identity_errors(model_version, checkpoint_sha256, classification_threshold)
    batch = getattr(predictor, "predict_many", None)
    batch_results: dict[int, dict[str, Any]] = {}
    if batch_size is not None and not 1 <= batch_size <= 16:
        raise ValueError("Batch size must be 1–16.")
    if batch_size and callable(batch) and not identity_errors:
        eligible = [(index, str(item["source_code"])) for index, item in enumerate(snippets, start=1)
                    if not _refusal(item) and str(item.get("language") or "").lower() in SUPPORTED_LANGUAGES]
        for offset in range(0, len(eligible), batch_size):
            group = eligible[offset:offset + batch_size]
            scored = batch([source for _, source in group])
            batch_results.update((index, raw) for (index, _), raw in zip(group, scored, strict=True))
    predictions: list[dict[str, Any]] = []
    for index, snippet in enumerate(snippets, start=1):
        predictions.append(
            _one_snippet(
                snippet,
                index=index,
                model_version=model_version,
                checkpoint_sha256=checkpoint_sha256,
                classification_threshold=classification_threshold,
                predictor=None if identity_errors else predictor,
                blocked_reason=identity_errors[0] if identity_errors else None,
                batch_result=batch_results.get(index),
            )
        )
    scored = [item for item in predictions if item["status"] == "scored"]
    truncated = sum(1 for item in scored if item.get("truncated"))
    return {
        "model_version": model_version,
        "checkpoint_sha256": checkpoint_sha256,
        "classification_threshold": classification_threshold,
        "threshold_adjusted_on_pilot_data": False,
        "input_contract": "source_code_snippet",
        "predictions": predictions,
        "summary": {
            "submitted": len(snippets),
            "scored": len(scored),
            "unsupported_language": sum(1 for item in predictions if item["status"] == "unsupported_language"),
            "rejected": sum(1 for item in predictions if item["status"] == "rejected"),
            "not_run": sum(1 for item in predictions if item["status"] == "not_run"),
            "truncation_rate": (truncated / len(scored)) if scored else None,
            "mean_latency_ms": _mean([item.get("latency_ms") for item in scored]),
        },
    }


def _one_snippet(
    snippet: dict[str, Any],
    *,
    index: int,
    model_version: str | None,
    checkpoint_sha256: str | None,
    classification_threshold: float | None,
    predictor: Predictor | None,
    blocked_reason: str | None,
    batch_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    base = {
        "snippet_id": str(snippet.get("snippet_id") or f"snippet-{index}"),
        "language": snippet.get("language"),
        "repository": snippet.get("repository"),
        "commit": snippet.get("commit"),
        "path": snippet.get("path"),
        "start_line": snippet.get("start_line"),
        "end_line": snippet.get("end_line"),
        "static_finding_id": snippet.get("static_finding_id"),
        "model_version": model_version,
        "checkpoint_sha256": checkpoint_sha256,
        "classification_threshold": classification_threshold,
        "input_kind": snippet.get("input_kind"),
    }
    refusal = _refusal(snippet)
    if refusal:
        return {**base, "status": "rejected", "reason": refusal, "label": None}
    if blocked_reason:
        return {**base, "status": "not_run", "reason": blocked_reason, "label": None}
    language = str(snippet.get("language") or "").lower()
    if language not in SUPPORTED_LANGUAGES:
        return {
            **base,
            "status": "unsupported_language",
            "reason": "The checkpoint supports php, python, javascript, and java.",
            "label": None,
        }
    if predictor is None:
        return {
            **base,
            "status": "not_run",
            "reason": "No predictor was supplied. This pilot command does not load the checkpoint.",
            "label": None,
        }
    try:
        raw = batch_result if batch_result is not None else predictor(str(snippet.get("source_code") or ""), language)
        return {**base, **_normalize_prediction(raw, float(classification_threshold))}
    except Exception as exc:  # noqa: BLE001 — one snippet must not abort the batch
        return {**base, "status": "error", "reason": str(exc), "label": None}


def _refusal(snippet: dict[str, Any]) -> str | None:
    kind = snippet.get("input_kind")
    if kind != "source_code":
        return "WebSec-AI classifies source-code snippets. URLs, HTTP responses, and DAST reports are refused."
    source = str(snippet.get("source_code") or "")
    if not source.strip():
        return "source_code is empty"
    stripped = source.strip()
    lowered = stripped.lower()
    if "\n" not in stripped and lowered.startswith(("http://", "https://")):
        return "a raw URL is not a source-code snippet"
    if stripped.startswith("HTTP/"):
        return "an HTTP response is not a source-code snippet"
    return None


def _normalize_prediction(raw: dict[str, Any], threshold: float) -> dict[str, Any]:
    vulnerable = float(raw["p_vulnerable"])
    secure = float(raw["p_secure"])
    if not all(isfinite(p) and 0 <= p <= 1 for p in (vulnerable, secure)):
        raise ValueError("Invalid binary classification probabilities.")
    label = 1 if vulnerable >= threshold else 0
    reported = raw.get("label")
    inconsistent = reported is not None and int(reported) != label
    return {
        "status": "scored",
        "label": label,
        "label_name": "vulnerable" if label == 1 else "secure",
        "p_vulnerable": vulnerable,
        "p_secure": secure,
        "decision": "threshold",
        "truncated": bool(raw.get("truncated")),
        "token_count": raw.get("token_count"),
        "latency_ms": raw.get("latency_ms"),
        "label_consistent_with_threshold": not inconsistent,
        "confirms_vulnerability": False,
    }


def _identity_errors(model_version: str | None, checkpoint_sha256: str | None, threshold: float | None) -> list[str]:
    errors = []
    if not str(model_version or "").strip():
        errors.append("model_version is required before scoring")
    if not str(checkpoint_sha256 or "").strip():
        errors.append("checkpoint_sha256 is required before scoring")
    if threshold is None:
        errors.append("classification_threshold is required and is not selected from pilot findings")
    return errors


def _mean(values: list[Any]) -> float | None:
    numbers = [float(value) for value in values if isinstance(value, (int, float)) and not isinstance(value, bool)]
    if not numbers:
        return None
    return sum(numbers) / len(numbers)
