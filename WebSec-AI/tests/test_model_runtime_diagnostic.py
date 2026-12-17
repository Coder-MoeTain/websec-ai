import os
from pathlib import Path

import pytest

from scripts.diagnose_model_runtime import (
    COMPLETE_MARKER,
    EXIT_MARKER,
    check_predictions,
    child_environment,
    observations,
    run_worker,
)


def test_real_checkpoint():
    artifacts = os.environ.get("WEBSEC_RUNTIME_DIAG_ARTIFACTS")
    if artifacts is None:
        pytest.skip("Opt in with python -m scripts.diagnose_model_runtime.")
    run_worker(os.environ["WEBSEC_RUNTIME_DIAG_DEVICE"],
               int(os.environ["WEBSEC_RUNTIME_DIAG_REPEATS"]), Path(artifacts))


@pytest.mark.parametrize("exit_code", [0, -1073741819, 3221225477])
def test_native_diagnostic_is_counted_even_if_workload_completed(exit_code):
    log = f"Windows fatal exception: access violation\n{COMPLETE_MARKER}\n{EXIT_MARKER}\n"
    result = observations(log, exit_code, False)
    assert result["workload_completed"] and result["atexit_seen"]
    assert result["native_diagnostic"] and result["access_violation_dumps"] == 1
    assert result["exit_hex"] == ("0x00000000" if exit_code == 0 else "0xC0000005")


def test_native_exit_status_is_detected_without_a_dump():
    result = observations("", -1073741819, False)
    assert result["native_diagnostic"] and not result["atexit_seen"]
    assert result["access_violation_dumps"] == 0


def test_timeout_has_no_child_exit_or_completion():
    result = observations("", None, True)
    assert result["timed_out"] and result["exit_code"] is None
    assert not result["workload_completed"]


def test_profiles_only_change_child_environment(monkeypatch):
    monkeypatch.setenv("OMP_NUM_THREADS", "4")
    monkeypatch.setenv("RAYON_NUM_THREADS", "16")
    monkeypatch.setenv("TOKENIZERS_PARALLELISM", "true")
    assert "OMP_NUM_THREADS" not in child_environment("default")
    assert "TOKENIZERS_PARALLELISM" not in child_environment("default")
    assert "RAYON_NUM_THREADS" not in child_environment("default")
    assert child_environment("omp1")["OMP_NUM_THREADS"] == "1"
    assert child_environment("omp1")["MKL_NUM_THREADS"] == "1"
    assert child_environment("tokenizers_serial")["TOKENIZERS_PARALLELISM"] == "false"
    assert child_environment("serial")["OMP_NUM_THREADS"] == "1"
    assert child_environment("serial")["TOKENIZERS_PARALLELISM"] == "false"
    assert child_environment("bounded")["RAYON_NUM_THREADS"] == "2"
    assert child_environment("default")["HF_HUB_OFFLINE"] == "1"
    assert os.environ["OMP_NUM_THREADS"] == "4"


def test_valid_probabilities_must_agree_with_the_bound_threshold():
    items = [{"p_secure": 0.6, "p_vulnerable": 0.4, "label": 0},
             {"p_secure": 0.5, "p_vulnerable": 0.5, "label": 1}]
    assert check_predictions(items, items, 0.45) == [0.4, 0.5]
    with pytest.raises(AssertionError, match="Label differs"):
        check_predictions(items, items, 0.55)
