"""Run the classification head on source code.

The pretrained encoder is never used as a vulnerability classifier on its own.
A fine-tuned checkpoint must verify before its weights are applied.
"""

from __future__ import annotations

import time
from typing import Any

from src.model.classifier import build_classifier
from src.model.labels import LABEL_NAMES, classify_vulnerable
from src.model.tokenizer import CodeTokenizer
from src.training.checkpoint_load import CheckpointRejected, get_cached_payload
from src.training.checkpoint_verify import verify_checkpoint


def load_for_inference(
    base_or_checkpoint: str, device_name: str, checkpoint: str | None = None, *,
    expected_sha256: str | None = None,
) -> tuple[Any, CodeTokenizer, str]:
    import torch
    from transformers import AutoConfig, AutoModel

    if not checkpoint:
        raise CheckpointRejected(
            ["No fine-tuned checkpoint was provided. The pretrained encoder is not a vulnerability classifier."],
            code="missing",
        )
    report = verify_checkpoint(checkpoint, expected_sha256=expected_sha256)
    if not report.get("ok"):
        raise CheckpointRejected(list(report.get("errors") or ["checkpoint verification failed"]), code="invalid")
    payload = get_cached_payload(str(report.get("sha256")))
    if payload is None:
        raise CheckpointRejected(["Verified checkpoint weights were not available to load."], code="invalid")
    tokenizer = CodeTokenizer(base_or_checkpoint, local_files_only=True)
    # The verified state dict supplies every parameter. Initializing fresh storage
    # avoids writing the checkpoint over the base model's file-backed parameters.
    encoder = AutoModel.from_config(AutoConfig.from_pretrained(base_or_checkpoint, local_files_only=True))
    model = build_classifier(encoder)
    model.load_state_dict(payload["model_state"], strict=True)
    model.to(torch.device(device_name))
    model.eval()
    pooling = model.pooling
    return model, tokenizer, pooling


def predict_label(
    model: Any,
    tokenizer: CodeTokenizer,
    source: str,
    device_name: str,
    max_length: int = 256,
    *,
    threshold: float | None = None,
) -> dict[str, Any]:
    """Score one snippet.

    Detection and evaluation pass the validation threshold. ``p_vulnerable`` is
    probability index 1. The vulnerable label is chosen when that probability
    is greater than or equal to the threshold. Omitting the threshold is an
    explicit argmax path and is not used by the Detect API.
    """
    import torch

    encoded = tokenizer.encode(source, max_length=max_length)
    input_ids = torch.tensor([encoded.input_ids], device=device_name)
    attention = torch.tensor([encoded.attention_mask], device=device_name)
    started = time.perf_counter()
    with torch.no_grad():
        logits = model(input_ids=input_ids, attention_mask=attention)
        probabilities = torch.softmax(logits, dim=-1)
    elapsed_ms = (time.perf_counter() - started) * 1000
    probs = [float(value) for value in probabilities[0].detach().cpu()]
    if len(probs) != 2:
        raise CheckpointRejected(["Classifier returned a probability vector that is not length 2."], code="invalid")
    p_vulnerable = float(probs[1])
    if threshold is None:
        label = int(torch.argmax(probabilities, dim=-1).item())
        decision = "argmax"
        applied_threshold = None
    else:
        applied_threshold = float(threshold)
        label = classify_vulnerable(p_vulnerable, applied_threshold)
        decision = "threshold"
    return {
        "label": label,
        "label_name": LABEL_NAMES.get(label, "unknown"),
        "probabilities": probs,
        "p_vulnerable": p_vulnerable,
        "p_secure": float(probs[0]),
        "decision": decision,
        "classification_threshold": applied_threshold,
        "latency_ms": elapsed_ms,
        "truncated": encoded.truncated,
        "region_truncated": encoded.region_truncated,
        "max_sequence_length": max_length,
        "output_shape": list(logits.shape),
    }


def predict_batch(
    model: Any, tokenizer: CodeTokenizer, sources: list[str], device_name: str,
    max_length: int, *, threshold: float,
) -> list[dict[str, Any]]:
    """Run a bounded batch through the same tokenization and classifier as single inference."""
    import torch

    if not 1 <= len(sources) <= 16:
        raise ValueError("A model batch must contain 1–16 snippets.")
    encodings = [tokenizer.encode(source, max_length=max_length, pad=True) for source in sources]
    ids = torch.tensor([item.input_ids for item in encodings], device=device_name)
    masks = torch.tensor([item.attention_mask for item in encodings], device=device_name)
    started = time.perf_counter()
    with torch.inference_mode():
        logits = model(input_ids=ids, attention_mask=masks)
        if tuple(logits.shape) != (len(sources), 2):
            raise CheckpointRejected(["Unexpected batch classifier output shape."], code="invalid")
        probabilities = torch.softmax(logits, dim=-1).cpu().tolist()
    elapsed = (time.perf_counter() - started) * 1000 / len(sources)
    return [
        {"p_secure": p_secure, "p_vulnerable": p_vulnerable,
         "label": classify_vulnerable(p_vulnerable, threshold),
         "truncated": encoded.truncated, "token_count": encoded.token_count_untruncated,
         "latency_ms": elapsed}
        for encoded, (p_secure, p_vulnerable) in zip(encodings, probabilities, strict=True)
    ]
