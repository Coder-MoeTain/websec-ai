import pytest

from src.pilot.classify import classify_snippets
from src.pilot.model_predictor import ModelUnavailable, build_predictor, preflight_checkpoint
from src.pilot.passive_cli import DEC10_SHA256


@pytest.mark.parametrize("device", ["cpu", "cuda"])
def test_december_10_checkpoint_batch_matches_single_inference(device):
    import torch

    if device == "cuda" and not torch.cuda.is_available():
        pytest.skip("CUDA unavailable.")
    try:
        _, _, digest, threshold = preflight_checkpoint()
    except ModelUnavailable as exc:
        pytest.skip(str(exc))
    if digest != DEC10_SHA256:
        pytest.skip("The December 10 checkpoint is not installed.")
    predictor = build_predictor(device=device, expected_sha256=DEC10_SHA256)
    samples = ["def hello():\n    return 'hello'\n", "def add(a, b):\n    return a + b\n"]
    individual = [predictor(s, "python") for s in samples]
    evidence = [{"input_kind": "source_code", "source_code": s, "language": "python"} for s in samples]
    results = classify_snippets(evidence, model_version=predictor.model_version, checkpoint_sha256=digest,
                                classification_threshold=threshold, predictor=predictor, batch_size=8)
    assert results["classification_threshold"] == pytest.approx(0.45)
    assert results["summary"]["scored"] == len(samples)
    assert predictor.provenance["threshold"]["validation_sha256"]
    assert predictor.provenance["base_inputs_sha256"]
    for single, batch in zip(individual, results["predictions"], strict=True):
        assert single["p_vulnerable"] == pytest.approx(batch["p_vulnerable"], abs=1e-5)
        assert single["label"] == batch["label"]
        assert batch["confirms_vulnerability"] is False
