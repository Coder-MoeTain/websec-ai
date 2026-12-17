"""Research-protocol, accumulation, checkpoint, and coverage tests."""

import json

import pytest

from src.constants import LANGUAGES
from src.dataset.coverage import slice_assessment
from src.dataset.split import assign_groups, assign_stratified, leakage_groups, reserve_independent_projects
from src.model.windows import iter_line_windows, localization_from_windows, preserve_region
from src.training.optim import finalize_accumulated_window, optimizer_step_count
from src.training.readiness import decide_readiness


class _WordTokenizer:
    def __call__(self, text, add_special_tokens=True, truncation=False):
        return {"input_ids": text.split() or ["empty"]}


def _record(sample_id, language="java", cwe="CWE-89", label=1, family="family-a", source="owasp-benchmark"):
    return {
        "sample_id": sample_id,
        "language": language,
        "cwe_id": cwe,
        "label": label,
        "synthetic": source == "synthetic",
        "provenance": {"source": source, "family_id": family, "project_id": family, "pair_id": family},
        "near_duplicate_cluster_id": sample_id,
        "structural_cluster_id": sample_id,
        "exact_cluster_id": sample_id,
    }


def test_related_and_near_duplicate_records_form_one_group():
    first = _record("a")
    second = _record("b", label=0)
    second["near_duplicate_cluster_id"] = "shared-cluster"
    first["near_duplicate_cluster_id"] = "shared-cluster"
    groups, membership = leakage_groups([first, second])
    assert membership["a"] == membership["b"]
    assert len(groups) == 1


def test_unfilled_split_is_recorded_instead_of_moving_records():
    assigned, notes = assign_groups(
        {"only": [{}, {}]},
        {"train": 0.70, "validation": 0.15, "test": 0.15},
        42,
        stratum="fixture",
    )
    assert assigned["train"] == ["only"]
    assert assigned["validation"] == []
    assert assigned["test"] == []
    assert any(note["assigned_to"] == "test" and note["size"] == 0 for note in notes)


def test_every_language_with_groups_reaches_training():
    groups = {}
    for language in LANGUAGES:
        for index in range(6):
            groups[f"{language}-{index}"] = [_record(f"{language}-{index}", language=language, label=index % 2)]
    assigned, _notes = assign_stratified(groups, {"train": 0.70, "validation": 0.15, "test": 0.15}, 42)
    trained = {groups[key][0]["language"] for key in assigned["train"]}
    assert trained == set(LANGUAGES)


def test_independent_projects_are_reserved_whole():
    groups = {
        f"case-{index}": [_record(f"case-{index}", language="php", label=index % 2, family=f"case-{index}", source="nist-sard")]
        for index in range(6)
    }
    reserved, notes = reserve_independent_projects(groups, 42, 0.15, min_records=20)
    assert reserved
    assert all(len(groups[key]) == 1 for key in reserved)
    php = next(note for note in notes if note["language"] == "php")
    assert php["reserved_projects"] == len(reserved)
    python = next(note for note in notes if note["language"] == "python")
    assert python["reserved_projects"] == 0


def test_synthetic_only_slice_is_not_scored():
    records = [_record("s1", language="python", label=1, source="synthetic"), _record("s2", language="python", label=0, source="synthetic")]
    assessment = slice_assessment(records, min_records=20, require_independent=True)
    assert assessment["status"] == "insufficient_data"
    assert assessment["scoreable"] is False


def test_region_focus_keeps_the_labeled_line():
    source = "".join(f"word{index}\n" for index in range(40))
    text, location, info = preserve_region(source, {"start_line": 35, "end_line": 36}, _WordTokenizer(), 8)
    assert info["focused"] is True
    assert "word34" in text
    assert location["start_line"] >= 1
    windows = iter_line_windows(source, _WordTokenizer(), 8, 3)
    assert windows
    assert windows[0]["start_line"] == 1
    assert localization_from_windows(windows, {"start_line": 35, "end_line": 36}, []) is False


def test_optimizer_steps_count_the_incomplete_window():
    assert optimizer_step_count(5, 2) == 3
    assert optimizer_step_count(4, 2) == 2
    assert optimizer_step_count(0, 2) == 0


def test_incomplete_accumulation_window_updates_weights():
    torch = pytest.importorskip("torch")
    torch.manual_seed(0)
    model = torch.nn.Linear(2, 1)
    optimizer = torch.optim.SGD(model.parameters(), lr=0.5)
    inputs = torch.tensor([[1.0, 0.0], [0.0, 1.0], [1.0, 1.0]])
    targets = torch.tensor([[1.0], [0.0], [1.0]])
    optimizer.zero_grad()
    window = 0
    steps = 0
    for index in range(3):
        loss = torch.nn.functional.mse_loss(model(inputs[index : index + 1]), targets[index : index + 1])
        loss.backward()
        window += 1
        if window == 2:
            before = model.weight.detach().clone()
            finalize_accumulated_window(model, optimizer, None, window, 1.0)
            assert not torch.equal(before, model.weight.detach())
            window = 0
            steps += 1
    assert window == 1
    before = model.weight.detach().clone()
    finalize_accumulated_window(model, optimizer, None, window, 1.0)
    assert not torch.equal(before, model.weight.detach())
    assert steps + 1 == optimizer_step_count(3, 2)


def test_checkpoint_reloads_the_saved_state(tmp_path):
    torch = pytest.importorskip("torch")
    from src.training.train import _save

    class Tiny(torch.nn.Module):
        def __init__(self):
            super().__init__()
            self.layer = torch.nn.Linear(2, 2)
            self.pooling = "pooler_output"

    model = Tiny()
    tokenizer = type("Tokenizer", (), {"max_length": 32})()
    path = tmp_path / "best.pt"
    _save(
        model,
        path,
        {"model": {"repository": "microsoft/codebert-base", "dropout": 0.1}, "training": {}},
        {"device": "cpu"},
        1,
        0.5,
        tokenizer,
        tmp_path,
    )
    restored = Tiny()
    with torch.no_grad():
        restored.layer.weight.zero_()
    payload = torch.load(path, map_location="cpu")
    restored.load_state_dict(payload["model_state"])
    assert torch.equal(restored.layer.weight, model.layer.weight)
    assert payload["tokenizer_path"]
    assert payload["model_config"]["num_labels"] == 2
    assert payload["base_repository"] == "microsoft/codebert-base"


def test_training_refuses_to_read_the_test_split():
    from src.training.train import _read_split

    with pytest.raises(RuntimeError, match="test split"):
        _read_split("test")


def test_readiness_requires_the_baseline_checks_and_rejects_generalization():
    decision = decide_readiness(
        {
            "train_nonempty": True,
            "validation_nonempty": True,
            "both_classes_in_train": True,
            "all_languages_in_train": True,
            "test_disjoint_from_train": True,
            "juliet_separated": True,
            "pretrained_present": True,
            "pretrained_separate_from_output": True,
            "generalization_limits": ["python cross-language evaluation is synthetic only"],
        }
    )
    assert decision["ready_for_baseline_training"] is True
    assert decision["ready_for_generalization_claims"] is False
    blocked = decide_readiness({"train_nonempty": False})
    assert blocked["ready_for_baseline_training"] is False


def test_same_seed_reproduces_the_assignment():
    groups = {f"group-{index}": [{}] * (index + 1) for index in range(8)}
    ratios = {"train": 0.70, "validation": 0.15, "test": 0.15}
    first, first_notes = assign_groups(groups, ratios, 42)
    second, second_notes = assign_groups(groups, ratios, 42)
    assert first == second
    assert first_notes == second_notes
    assert json.dumps(first) == json.dumps(second)
