"""Recover commit dates for recorded source revisions from local Git snapshots."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime
import json
import os
from pathlib import Path
import re
import subprocess

from src.evaluation.baseline_study import load_frozen_splits
from src.io_utils import sha256_file
from src.paths import DATA_DIR, REPORTS_DIR, SPLITS_DIR

LOCAL_SNAPSHOTS = ("owasp-benchmark", "owasp-benchmark-python", "badass")


def _git(directory: Path, *args: str) -> str:
    env = os.environ | {"GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1"}
    return subprocess.check_output(
        ["git", "--no-pager", "-C", str(directory), *args], env=env, encoding="utf-8",
        stderr=subprocess.DEVNULL, timeout=10,
    ).strip()


def local_date(directory: Path, revision: str) -> str | None:
    if not (directory / ".git").exists() or not re.fullmatch(r"[a-f0-9]{40}", revision):
        return None
    try:
        if Path(_git(directory, "rev-parse", "--show-toplevel")).resolve() != directory.resolve():
            return None
        sha, date = _git(directory, "show", "-s", "--format=%H%x09%cI", revision, "--").split("\t")
        observed = datetime.fromisoformat(date)
        if sha == revision and observed.utcoffset() is not None:
            return date
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return None


def audit(split_dir: Path, checkouts: Path) -> dict:
    splits, _, dataset = load_frozen_splits(split_dir)
    counters: Counter = Counter()
    dates: dict[tuple[str, str], str | None] = {}
    coverage: Counter = Counter()
    for split_name, rows in splits.items():
        for row in rows:
            provenance = row["provenance"]
            source = provenance["source"]
            revision = provenance.get("commit")
            counters[(split_name, source, "records")] += 1
            if source not in LOCAL_SNAPSHOTS or not isinstance(revision, str):
                continue
            key = (source, revision)
            if key not in dates:
                dates[key] = local_date(checkouts / source, revision)
            if dates[key] is not None:
                coverage[key] += 1
                counters[(split_name, source, "records_with_local_commit_date")] += 1
    per_split: dict = {}
    for (name, source, kind), count in sorted(counters.items()):
        destination = per_split.setdefault(name, {}).setdefault(source, {"records_with_local_commit_date": 0})
        destination[kind] = count
    return {
        "status": "PARTIAL_LOCAL_REVISION_DATES",
        "split_manifest_sha256": dataset["manifest_sha256"],
        "records": sum(map(len, splits.values())),
        "records_with_local_commit_date": sum(coverage.values()),
        "observed_on_inferred": False,
        "scope": "A commit date is revision evidence only, not a row observation or label-review date.",
        "revisions": [
            {"source": source, "commit": rev, "committed_at": dates[(source, rev)], "frozen_records": count}
            for (source, rev), count in sorted(coverage.items())
        ],
        "by_split_and_source": per_split,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split-dir", type=Path, default=SPLITS_DIR)
    parser.add_argument("--checkouts", type=Path, default=DATA_DIR / "external")
    parser.add_argument("--output", type=Path, default=REPORTS_DIR / "research" / "reference_snapshot_dates.json")
    args = parser.parse_args()
    try:
        report = audit(args.split_dir, args.checkouts)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8", newline="\n") as out:
            out.write(json.dumps(report, indent=2) + "\n")
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Snapshot audit not published: {exc}\n")
    print(f"{args.output} sha256={sha256_file(args.output)}")


if __name__ == "__main__":
    main()
