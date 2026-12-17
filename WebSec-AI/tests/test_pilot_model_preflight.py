import pytest

from src.pilot.model_predictor import ModelUnavailable, build_predictor
from src.training import lineage
from src.training import checkpoint_verify


def test_pilot_rejects_mismatched_checkpoint_before_native_weight_load(tmp_path, monkeypatch):
    checkpoint = tmp_path / "best.pt"
    checkpoint.write_bytes(b"fixture checkpoint bytes")
    seen = []

    def reject_binding(*, checkpoint_sha256, config, checkpoint):
        seen.append(checkpoint_sha256)
        return {"accepted": False, "errors": ["checkpoint_hash_mismatch"]}

    def unexpected_verification(*args, **kwargs):
        pytest.fail("A mismatched checkpoint reached weight verification.")

    monkeypatch.setattr(lineage, "resolve_detection_threshold", reject_binding)
    monkeypatch.setattr(checkpoint_verify, "verify_checkpoint", unexpected_verification)
    with pytest.raises(ModelUnavailable, match="checkpoint_hash_mismatch"):
        build_predictor(checkpoint=str(checkpoint))
    assert len(seen) == 1 and len(seen[0]) == 64
