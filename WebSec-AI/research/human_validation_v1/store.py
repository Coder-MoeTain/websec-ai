"""SQLite persistence for the Human Validation Center."""

from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from src.paths import DATASETS_DIR

_LOCK = threading.RLock()
_SCHEMA_VERSION = 1

_MIGRATION_1 = (
    """
    CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS human_validation_projects (
        id TEXT PRIMARY KEY,
        slug TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        description TEXT NOT NULL,
        dataset_version TEXT NOT NULL,
        dataset_manifest_hash TEXT NOT NULL,
        protocol_version TEXT NOT NULL,
        status TEXT NOT NULL,
        source_kind TEXT NOT NULL,
        n_source_cases INTEGER NOT NULL,
        import_hash TEXT,
        export_status TEXT NOT NULL DEFAULT 'none',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS human_validation_cases (
        id TEXT PRIMARY KEY,
        project_id TEXT NOT NULL REFERENCES human_validation_projects(id),
        blinded_id TEXT NOT NULL,
        case_version INTEGER NOT NULL DEFAULT 1,
        content_hash TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        instructions TEXT NOT NULL,
        context_json TEXT NOT NULL,
        status TEXT NOT NULL,
        UNIQUE(project_id, blinded_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS human_validation_evidence (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES human_validation_cases(id),
        kind TEXT NOT NULL,
        label TEXT NOT NULL,
        body TEXT NOT NULL,
        content_hash TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS human_validation_hidden_maps (
        case_id TEXT PRIMARY KEY REFERENCES human_validation_cases(id),
        map_json TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS human_validation_reviewers (
        user_id TEXT PRIMARY KEY,
        display_name TEXT NOT NULL,
        role TEXT NOT NULL,
        created_at TEXT NOT NULL,
        created_by TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS human_validation_assignments (
        id TEXT PRIMARY KEY,
        project_id TEXT NOT NULL REFERENCES human_validation_projects(id),
        case_id TEXT NOT NULL REFERENCES human_validation_cases(id),
        reviewer_user_id TEXT NOT NULL,
        slot TEXT NOT NULL CHECK (slot IN ('A', 'B', 'ADJUDICATOR')),
        status TEXT NOT NULL,
        assigned_at TEXT NOT NULL,
        assigned_by TEXT NOT NULL,
        reassignment_reason TEXT,
        active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1))
    )
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS hv_assign_active_slot
        ON human_validation_assignments(case_id, slot) WHERE active = 1
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS hv_assign_active_reviewer_case
        ON human_validation_assignments(case_id, reviewer_user_id) WHERE active = 1
    """,
    """
    CREATE TABLE IF NOT EXISTS human_validation_reviews (
        id TEXT PRIMARY KEY,
        project_id TEXT NOT NULL REFERENCES human_validation_projects(id),
        case_id TEXT NOT NULL REFERENCES human_validation_cases(id),
        reviewer_user_id TEXT NOT NULL,
        decision TEXT,
        confidence TEXT,
        rationale TEXT,
        evidence_references TEXT,
        submitted_at TEXT,
        review_version INTEGER NOT NULL,
        content_hash TEXT,
        case_hash TEXT NOT NULL,
        protocol_version TEXT NOT NULL,
        locked INTEGER NOT NULL DEFAULT 0 CHECK (locked IN (0, 1)),
        is_draft INTEGER NOT NULL DEFAULT 1 CHECK (is_draft IN (0, 1)),
        UNIQUE(reviewer_user_id, case_id, review_version)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS human_validation_adjudications (
        id TEXT PRIMARY KEY,
        project_id TEXT NOT NULL REFERENCES human_validation_projects(id),
        case_id TEXT NOT NULL REFERENCES human_validation_cases(id),
        adjudicator_user_id TEXT NOT NULL,
        decision TEXT NOT NULL,
        rationale TEXT NOT NULL,
        evidence_references TEXT,
        submitted_at TEXT NOT NULL,
        content_hash TEXT NOT NULL,
        protocol_version TEXT NOT NULL,
        review_a_id TEXT NOT NULL REFERENCES human_validation_reviews(id),
        review_b_id TEXT NOT NULL REFERENCES human_validation_reviews(id)
    )
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS hv_adjudication_one_per_case
        ON human_validation_adjudications(case_id)
    """,
    """
    CREATE TABLE IF NOT EXISTS human_validation_audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        at TEXT NOT NULL,
        actor_user_id TEXT NOT NULL,
        actor_role TEXT NOT NULL,
        event TEXT NOT NULL,
        project_id TEXT,
        case_id TEXT,
        detail_json TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS human_validation_exports (
        id TEXT PRIMARY KEY,
        project_id TEXT NOT NULL REFERENCES human_validation_projects(id),
        format TEXT NOT NULL,
        created_at TEXT NOT NULL,
        created_by TEXT NOT NULL,
        path TEXT NOT NULL,
        content_hash TEXT NOT NULL,
        includes_pseudonyms INTEGER NOT NULL DEFAULT 1
    )
    """,
)


def db_path() -> Path:
    explicit = os.environ.get("WEBSEC_HV_DB", "").strip()
    if explicit:
        return Path(explicit)
    return DATASETS_DIR / "human_validation_v1" / "human_validation.sqlite3"


def export_dir() -> Path:
    explicit = os.environ.get("WEBSEC_HV_EXPORT_DIR", "").strip()
    if explicit:
        return Path(explicit)
    return DATASETS_DIR / "human_validation_v1" / "exports"


def connect() -> sqlite3.Connection:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def migrate(conn: sqlite3.Connection) -> None:
    conn.execute("BEGIN")
    try:
        for statement in _MIGRATION_1:
            conn.execute(statement)
        row = conn.execute("SELECT version FROM schema_migrations WHERE version = ?", (_SCHEMA_VERSION,)).fetchone()
        if row is None:
            conn.execute(
                "INSERT INTO schema_migrations(version, applied_at) VALUES (?, datetime('now'))",
                (_SCHEMA_VERSION,),
            )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise


@contextmanager
def session() -> Iterator[sqlite3.Connection]:
    with _LOCK:
        conn = connect()
        try:
            migrate(conn)
            yield conn
        finally:
            conn.close()


def row_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {key: row[key] for key in row.keys()}
