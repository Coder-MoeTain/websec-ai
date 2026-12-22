"""JEPA sidecar: secret-free features, off-by-default, fail-open, advisory-only.

Model tests are skipped when PyTorch is unavailable (e.g. the research server's
dependency-free runtime); the feature/service invariants run everywhere.
"""

from __future__ import annotations

import pytest

from research.jepa_v1 import (
    MODEL_AVAILABLE,
    JepaService,
    WorldModel,
    exchange_to_features,
    is_secret_free,
    jepa_mode,
    neutral_score,
)

_SECRETY = {
    "method": "POST",
    "url": "http://127.0.0.1:3000/login?token=abcdEFGH1234&user=pat",
    "status": 200,
    "req_size": 512,
    "resp_size": 2048,
    "req_content_type": "application/json",
    "resp_content_type": "text/html; charset=utf-8",
    "params": {"token": "abcdEFGH1234", "user": "pat"},
}


def test_mode_defaults_off(monkeypatch) -> None:
    monkeypatch.delenv("WEBSEC_JEPA_MODE", raising=False)
    assert jepa_mode() == "off"


def test_features_are_numeric_and_secret_free() -> None:
    desc = exchange_to_features(_SECRETY)
    vec = desc.to_vector()
    assert len(vec) == 16
    assert all(isinstance(x, (int, float)) for x in vec)
    assert is_secret_free(desc) is True
    # No secret value leaks into the numeric vector.
    joined = " ".join(str(x) for x in vec)
    for leaked in ("abcdEFGH1234", "pat", "token", "127.0.0.1", "login"):
        assert leaked not in joined


def test_features_deterministic() -> None:
    assert exchange_to_features(_SECRETY).to_vector() == exchange_to_features(_SECRETY).to_vector()


def test_path_ids_collapse_to_same_structure() -> None:
    a = exchange_to_features({"method": "GET", "url": "http://127.0.0.1:3000/users/12345/profile"})
    b = exchange_to_features({"method": "GET", "url": "http://127.0.0.1:3000/users/67890/profile"})
    assert a.path_hash == b.path_hash


def test_service_off_returns_neutral(monkeypatch) -> None:
    monkeypatch.setenv("WEBSEC_JEPA_MODE", "off")
    out = JepaService().score_exchange(_SECRETY)
    assert out["status"] == "mode_off"
    assert out["advisory"] is True
    assert out["surprise"] == 0.0


def test_service_fail_open_on_bad_input(monkeypatch) -> None:
    monkeypatch.setenv("WEBSEC_JEPA_MODE", "shadow")

    class Boom(WorldModel):
        def score(self, features):  # noqa: ANN001
            raise RuntimeError("explode")

    out = JepaService(model=Boom()).score_exchange(_SECRETY)
    assert out["status"] == "error_failed_open"
    assert out["advisory"] is True
    assert out["surprise"] == 0.0


def test_service_shadow_untrained_is_neutral_and_advisory(monkeypatch) -> None:
    monkeypatch.setenv("WEBSEC_JEPA_MODE", "shadow")
    out = JepaService().score_exchange(_SECRETY)
    assert out["advisory"] is True
    assert out.get("decision") is None
    # Untrained (or torch-unavailable) model must not assert a positive signal.
    assert out["trained"] is False
    assert out["surprise"] == 0.0


def test_neutral_score_shape() -> None:
    n = neutral_score()
    for k in ("surprise", "uncertainty", "p_no_change", "p_refused"):
        assert n[k] == 0.0
    assert n["trained"] is False


@pytest.mark.skipif(not MODEL_AVAILABLE, reason="PyTorch not installed")
def test_trained_model_scores_in_range(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("WEBSEC_JEPA_MODE", "active")
    model = WorldModel()
    model.mark_trained()
    out = JepaService(model=model).score_exchange(_SECRETY)
    assert out["trained"] is True
    for k in ("surprise", "uncertainty", "p_no_change", "p_refused"):
        assert 0.0 <= out[k] <= 1.0
    # save/load round-trip
    ckpt = tmp_path / "wm.pt"
    model.save(str(ckpt))
    reloaded = WorldModel()
    reloaded.load(str(ckpt))
    assert reloaded.trained is True
