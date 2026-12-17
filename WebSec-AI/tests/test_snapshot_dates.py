import shutil
import subprocess

import pytest

from src.evaluation import snapshot_dates


@pytest.mark.skipif(shutil.which("git") is None, reason="Git is required to create a disposable local revision")
def test_local_revision_checks_exact_repository_and_commit(tmp_path):
    repo = tmp_path / "source"
    repo.mkdir()
    subprocess.run(["git", "init", "--quiet", str(repo)], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgSign=false", "commit", "--allow-empty", "--no-verify", "--quiet", "-m", "fixture"],
        check=True,
    )
    revision = snapshot_dates._git(repo, "rev-parse", "HEAD")
    assert snapshot_dates.local_date(repo, revision) == snapshot_dates._git(repo, "show", "-s", "--format=%cI")
    assert snapshot_dates.local_date(repo, revision[:12]) is None
    assert snapshot_dates.local_date(repo, "0" * 40) is None
    child = repo / "unversioned"
    child.mkdir()
    assert snapshot_dates.local_date(child, revision) is None


def test_audit_reports_only_explicit_verified_revision_dates(tmp_path, monkeypatch):
    dated = {"provenance": {"source": "badass", "commit": "a" * 40}}
    undated = {"provenance": {"source": "synthetic"}}
    monkeypatch.setattr(snapshot_dates, "load_frozen_splits", lambda _: (
        {"train": [dated, dated, undated], "test": [dated]}, None, {"manifest_sha256": "split-manifest"},
    ))
    seen = []

    def fake_date(path, revision):
        seen.append((path.name, revision))
        return "2024-01-01T10:00:00+00:00"

    monkeypatch.setattr(snapshot_dates, "local_date", fake_date)
    report = snapshot_dates.audit(tmp_path, tmp_path)
    assert seen == [("badass", "a" * 40)]
    assert report["records"] == 4 and report["records_with_local_commit_date"] == 3
    assert report["revisions"][0]["frozen_records"] == 3
    assert report["observed_on_inferred"] is False
    assert report["by_split_and_source"]["train"]["synthetic"]["records_with_local_commit_date"] == 0
