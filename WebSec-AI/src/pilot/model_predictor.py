"""Adapter from the verified fine-tuned checkpoint to the pilot predictor contract.

A missing checkpoint is an error. This module does not invent scores.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable


class ModelUnavailable(RuntimeError):
    """The fine-tuned weights or their bound threshold cannot be used."""


def preflight_checkpoint(checkpoint: str | None = None) -> tuple[dict[str, Any], Path, str, float]:
    """Check weight presence and threshold provenance without loading the model."""
    from src.config import load_config
    from src.paths import ROOT
    from src.training.checkpoint_load import cached_sha256
    from src.training.lineage import resolve_detection_threshold

    config = load_config()
    training = config["training"]
    path = ROOT / Path(checkpoint) if checkpoint else ROOT / training["output_dir"] / "best.pt"
    if not path.is_file():
        raise ModelUnavailable(
            "Fine-tuned checkpoint weights are not available. Refusing to mark snippets as scored."
        )
    try:
        sha = cached_sha256(path)
        binding = resolve_detection_threshold(checkpoint_sha256=sha, config=config, checkpoint=path)
    except (OSError, ValueError) as exc:
        raise ModelUnavailable("Could not read the checkpoint or threshold binding.") from exc
    if not binding.get("accepted"):
        reasons = "; ".join(binding.get("errors") or ["threshold binding was rejected"])
        raise ModelUnavailable(reasons)
    try:
        threshold = float(binding["threshold"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ModelUnavailable("The checkpoint binding has no valid threshold.") from exc
    if not 0 <= threshold <= 1:
        raise ModelUnavailable("The bound threshold is outside the probability range.")
    return config, path, sha, threshold


def build_predictor(
    *, checkpoint: str | None = None, device: str = "cpu", expected_sha256: str | None = None,
) -> Callable[[str, str], dict[str, Any]]:
    config, path, sha, threshold = preflight_checkpoint(checkpoint)
    if expected_sha256 is not None and sha != expected_sha256:
        raise ModelUnavailable("The available checkpoint does not match the required model version.")
    training = config["training"]
    from src.model.inference import load_for_inference, predict_batch, predict_label
    from src.paths import ROOT
    from src.training.checkpoint_load import CheckpointRejected
    from src.training.checkpoint_verify import verify_checkpoint
    from src.training.lineage import resolve_detection_threshold

    try:
        verification = verify_checkpoint(path, expected_sha256=sha, config=config)
    except CheckpointRejected as exc:
        raise ModelUnavailable(str(exc)) from exc
    if not verification.get("ok"):
        reasons = "; ".join(verification.get("errors") or ["checkpoint verification failed"])
        raise ModelUnavailable(reasons)
    try:
        model, tokenizer, _pooling = load_for_inference(
            str(ROOT / training["base_model_dir"]), device, checkpoint=str(path),
            expected_sha256=sha,
        )
    except CheckpointRejected as exc:
        raise ModelUnavailable(str(exc)) from exc

    def predict(source: str, language: str) -> dict[str, Any]:
        del language  # language gating happens before the predictor is called
        scored = predict_label(
            model, tokenizer, source, device,
            max_length=int(verification["max_sequence_length"]), threshold=threshold,
        )
        return {
            "p_vulnerable": scored["p_vulnerable"],
            "p_secure": scored["p_secure"],
            "label": scored["label"],
            "latency_ms": scored["latency_ms"],
            "truncated": scored["truncated"],
            "token_count": scored.get("token_count"),
            "classification_threshold": threshold,
            "checkpoint_sha256": sha,
        }

    predict.checkpoint_sha256 = sha  # type: ignore[attr-defined]
    predict.classification_threshold = threshold  # type: ignore[attr-defined]
    predict.model_version = f"codebert-binary-{sha}"  # type: ignore[attr-defined]
    binding = resolve_detection_threshold(checkpoint_sha256=sha, config=config, checkpoint=path)
    if not binding.get("accepted") or binding.get("threshold") != threshold:
        raise ModelUnavailable("The checkpoint's threshold binding changed during model initialization.")
    predict.provenance = {  # type: ignore[attr-defined]
        "threshold": {key: binding.get(key) for key in ("source", "criterion", "validation_sha256",
                      "dataset_manifest_sha256", "config_sha256")},
        "base_inputs_sha256": verification.get("base_input_sha256"),
        "embedded_training_job_id": verification.get("job_id"),
        "epoch": verification.get("epoch"),
        "device": device,
    }
    predict.predict_many = lambda sources: predict_batch(  # type: ignore[attr-defined]
        model, tokenizer, sources, device, int(verification["max_sequence_length"]), threshold=threshold,
    )
    return predict
