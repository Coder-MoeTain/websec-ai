"""Publish verified SQLite snapshots without replacing a live database."""

from __future__ import annotations

import os
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path

from src.pilot.passive_jobs import _SCHEMA_VERSION


def snapshot(source: Path, destination: Path, *, restoring: bool = False) -> None:
    if not source.is_file():
        raise ValueError("Assessment database source is not a regular file.")
    if destination.exists():
        raise FileExistsError("Assessment database destination already exists.")
    fd, name = tempfile.mkstemp(prefix=".assessment-snapshot-", dir=destination.parent)
    os.close(fd)
    stage = Path(name)
    try:
        deadline = time.monotonic() + 30

        def check_deadline(_status: int, _remaining: int, _total: int) -> None:
            if time.monotonic() >= deadline:
                raise TimeoutError("Assessment snapshot timed out.")

        with (
            closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)) as live,
            closing(sqlite3.connect(stage, timeout=5)) as copy,
        ):
            live.backup(copy, pages=128, progress=check_deadline, sleep=0.1)
            version = copy.execute("PRAGMA user_version").fetchone()[0]
            tables = {name for (name,) in copy.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            if not 1 <= version <= _SCHEMA_VERSION or not {"jobs", "audit_events", "worker_health"} <= tables:
                raise ValueError("Unsupported or incomplete assessment database schema.")
            if copy.execute("PRAGMA integrity_check").fetchall() != [("ok",)] or copy.execute(
                "PRAGMA foreign_key_check"
            ).fetchone() is not None:
                raise ValueError("Assessment snapshot failed SQLite integrity checks.")
            copy.execute("PRAGMA journal_mode = DELETE")
            if restoring:
                with copy:
                    copy.execute("DELETE FROM worker_health")
        # A hard link publishes the already closed snapshot atomically and
        # fails if a second process won the destination path meanwhile.
        with stage.open("rb+") as handle:
            os.fsync(handle.fileno())
        os.link(stage, destination)
    finally:
        for path in (stage, *(stage.with_name(stage.name + suffix) for suffix in ("-wal", "-shm", "-journal"))):
            path.unlink(missing_ok=True)
