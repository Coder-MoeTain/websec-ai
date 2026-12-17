def test_download_does_not_substitute_another_model(monkeypatch):
    import huggingface_hub

    def fail(repo_id, *args, **kwargs):
        raise RuntimeError(f"unavailable: {repo_id}")

    monkeypatch.setattr(huggingface_hub, "model_info", fail)
    from src.model.download_model import download_codebert

    try:
        download_codebert()
    except SystemExit as exc:
        message = str(exc)
    else:
        raise AssertionError("download_codebert should exit when CodeBERT cannot be downloaded")
    assert "microsoft/codebert-base" in message
    assert "distilbert" not in message.lower()
    assert "alternative" in message.lower() or "No alternative" in message
