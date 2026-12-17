"""Project CodeNet source record.

The GitHub repository documents a large programming-contest corpus. Submission
status means accepted or rejected by an online judge. That is not a
vulnerability label. The multi-gigabyte archive is not downloaded, and no
CodeNet file is labeled vulnerable or secure.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any


def inspect_checkout(root: Path, commit: str | None) -> dict[str, Any]:
    readme = root / "README.md"
    excerpt = ""
    if readme.is_file():
        excerpt = "\n".join(readme.read_text(encoding="utf-8", errors="replace").splitlines()[:80])
    has_vulnerability_table = "cwe" in excerpt.lower() and "vulnerability label" in excerpt.lower()
    return {
        "status": "ok" if readme.is_file() else "failed",
        "commit": commit,
        "license": "Apache-2.0 for the GitHub project documentation and code. Contest submissions have their own upstream terms.",
        "records": 0,
        "vulnerability_labels_present": has_vulnerability_table,
        "full_archive_downloaded": False,
        "reason": (
            "Project CodeNet submission metadata describes online-judge outcomes such as Accepted and Wrong Answer. "
            "It does not provide CWE or vulnerable/secure labels. No samples were invented from this corpus, "
            "and the 7.8 GB archive was not downloaded."
        ),
        "readme_present": readme.is_file(),
    }
