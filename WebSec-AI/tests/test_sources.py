from src.dataset.sources.codenet import inspect_checkout
from src.dataset.sources.snyk import check_repository
from src.net import DownloadError


def test_missing_snyk_repository_writes_no_samples(monkeypatch):
    def fail(url: str, timeout: int = 30, max_bytes: int | None = None) -> bytes:
        raise DownloadError(f"HTTP 404 for {url}")

    monkeypatch.setattr("src.dataset.sources.snyk.fetch_bytes", fail)
    result = check_repository()
    assert result["status"] == "failed"
    assert result["records"] == 0
    assert "does not exist" in result["reason"]


def test_codenet_readme_is_not_turned_into_vulnerability_labels(tmp_path):
    (tmp_path / "README.md").write_text(
        "Submission status may be Accepted or Wrong Answer.\nThe dataset does not assign CWE labels.\n",
        encoding="utf-8",
    )
    result = inspect_checkout(tmp_path, "abc")
    assert result["records"] == 0
    assert result["vulnerability_labels_present"] is False
    assert result["full_archive_downloaded"] is False
