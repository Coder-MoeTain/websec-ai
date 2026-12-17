from src.model.tokenizer import covered_character_end, region_was_truncated
from src.training.metrics import binary_metrics, majority_label


def test_region_past_the_kept_tokens_is_recorded():
    source = "line one\nline two\nline three\n"
    offsets = [(0, 4), (5, 8)]
    assert covered_character_end([(0, 0), (0, 4), (5, 8), (0, 0)]) == 8
    assert region_was_truncated(source, {"start_line": 3, "end_line": 3}, offsets, truncated=True) is True
    assert region_was_truncated(source, {"start_line": 1, "end_line": 1}, offsets, truncated=True) is False
    assert region_was_truncated(source, {"start_line": 3, "end_line": 3}, offsets, truncated=False) is False


def test_binary_metrics_match_the_confusion_matrix():
    metrics = binary_metrics([1, 1, 0, 0], [1, 0, 0, 0])
    assert metrics["true_positive"] == 1
    assert metrics["false_negative"] == 1
    assert metrics["true_negative"] == 2
    assert metrics["false_positive"] == 0
    assert metrics["false_positive_rate"] == 0
    assert metrics["false_negative_rate"] == 0.5
    assert metrics["confusion_matrix"]["matrix"] == [[2, 0], [1, 1]]


def test_majority_label_breaks_ties_as_vulnerable():
    assert majority_label([0, 1]) == 1
    assert majority_label([0, 0, 1]) == 0


def test_classifier_forward_shape():
    torch = __import__("pytest").importorskip("torch")
    pytest = __import__("pytest")
    pytest.importorskip("transformers")
    from transformers import RobertaConfig, RobertaModel

    from src.model.classifier import build_classifier

    config = RobertaConfig(
        vocab_size=100,
        hidden_size=32,
        num_hidden_layers=1,
        num_attention_heads=4,
        intermediate_size=64,
        max_position_embeddings=32,
    )
    model = build_classifier(RobertaModel(config), dropout=0.0)
    logits = model(input_ids=torch.ones(2, 6, dtype=torch.long), attention_mask=torch.ones(2, 6, dtype=torch.long))
    assert tuple(logits.shape) == (2, 2)
    assert model.pooling == "pooler_output"
