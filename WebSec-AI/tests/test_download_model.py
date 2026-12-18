def test_download_fails_closed_after_codebert_removal():
    from src.model.download_model import download_and_verify, main

    try:
        download_and_verify()
    except RuntimeError as exc:
        message = str(exc)
    else:
        raise AssertionError("download_and_verify should raise after retired binary classifier removal")
    assert "codebert_removed" in message.lower()
    assert main([]) == 2
