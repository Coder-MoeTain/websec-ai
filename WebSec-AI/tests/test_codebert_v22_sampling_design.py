import numpy as np
import pytest
from sklearn.metrics import matthews_corrcoef

from src.evaluation.codebert_v22_independent_metrics import _weighted
from src.evaluation.codebert_v22_sampling_design import joint_probabilities, mcc_delta, simulate, trace_diagnostics


def _row(label, head, sliding, long=False):
    def window(score, start, end):
        return {"start_char": start, "end_char_exclusive": end, "raw_window_probability": score}
    windows = [window(head, 0, 100)] + ([window(sliding, 80, 120)] if long else [])
    return {"recorded_label": label, "scores": {"head": head, "sliding_max": sliding},
            "default_decisions": {"head": head > .5, "sliding_max": sliding > .5},
            "context": {"head": {"omitted_head_tokens": 20 if long else 0, "windows": [window(head, 0, 100)]},
                        "sliding": {"windows": windows}}}


def test_trace_accounts_for_length_new_flags_and_cutoff_ties():
    rows = [_row(1, .2, .8, True), _row(0, .3, .4, True), _row(0, .5, .5), _row(1, .7, .7)]
    result = trace_diagnostics({"records": rows}, .5, 1e-5)
    assert result["cohorts"]["long"]["higher_max_score"] == 2
    assert result["cohorts"]["long"]["head_to_max_positive"] == 1
    assert result["head_confusion_tn_fp_fn_tp"] == [1, 1, 1, 1]
    assert result["long_head_negative_by_label"] == {"0": 1, "1": 1}
    assert result["exact_cutoff_scores"] == result["decisions_changed_from_archived_rule"] == 2
    rows[0]["context"]["sliding"]["windows"][0]["raw_window_probability"] = .205
    with pytest.raises(ValueError, match="first window"):
        trace_diagnostics({"records": rows}, .5, 1e-5)


def test_clustered_delta_matches_frozen_scorer_for_paired_bootstrap_weights():
    y = np.array([0, 0, 0, 1, 1, 1])
    head = np.array([0, 0, 1, 0, 0, 1])
    max_ = np.array([0, 1, 1, 0, 1, 1])
    counts = np.array([[8, 2, 1, 5, 1, 3], [3, 0, 2, 0, 3, 4], [3, 1, 2, 0, 0, 0]])
    result = mcc_delta(counts)
    expected = _weighted(y, max_, counts, .5)["mcc"] - _weighted(y, head, counts, .5)["mcc"]
    np.testing.assert_allclose(result, expected, equal_nan=True)
    for row in counts[:2]:
        assert mcc_delta(row) == pytest.approx(matthews_corrcoef(np.repeat(y, row), np.repeat(max_, row))
                                               - matthews_corrcoef(np.repeat(y, row), np.repeat(head, row)))
    assert np.isnan(result[-1])


def test_planning_is_reproducible_and_null_does_not_report_superiority():
    design = {
        "study_replicates": 8, "bootstrap_draws_per_study": 20,
        "candidate_project_families": [30, 60], "possible_rows_per_family": [4, 8],
        "simulation_seed": 13, "target_detection_probability": .8, "proposed_minimum_mcc_gain": .05,
        "scenario_rates": {"head_recall": .7, "head_false_positive_rate": .1},
        "scenarios": [{"name": "null", "prevalence": .3, "within_family_correlation": .15,
                       "extra_positive_recall": 0., "extra_false_positive_rate": 0.}],
    }
    protocol = {"min_project_families": 30, "min_families_per_class": 10, "minimum_valid_draw_fraction": .95}
    result = simulate(design, protocol)
    assert result == simulate(design, protocol)
    null = result["null"]
    assert null["assumed_population_mcc_difference"] == 0.
    assert null["smallest_simulated_family_count_meeting_target"] is None
    assert all(row["probability_ci_lower_above_zero"] == 0. for row in null["results"])
    with pytest.raises(ValueError, match="violates"):
        joint_probabilities(design["scenario_rates"], design["scenarios"][0] | {"extra_positive_recall": .5})
