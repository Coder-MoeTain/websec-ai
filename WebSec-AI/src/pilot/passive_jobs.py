"""Local SQLite queue for already-normalized, redacted assessment evidence.

The caller supplies a pure offline processor and a redacted JSON result. The
queue does not interpret evidence, run any external tools, or log callback data.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
import sqlite3
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

_SCHEMA_VERSION = 2
_LIST_LIMIT = 100
_AUDIT_LIMIT = 200
_PAYLOAD_LIMIT = 4 * 1024 * 1024
_RESULT_LIMIT = 8 * 1024 * 1024
_TERMINAL = frozenset({"succeeded", "failed", "cancelled"})
_SUMMARY_COLUMNS = (
    "job_id, status, actor, attempts, max_attempts, created_at, updated_at, "
    "started_at, finished_at, error"
)
_IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9._-]{8,128}\Z")
LOG = logging.getLogger("websec.passive.jobs")


class IdempotencyConflict(ValueError):
    """A submission identity was reused for different evidence."""


class QueueFull(RuntimeError):
    """The pending-job cap was reached."""

_MIGRATION_1 = (
    """
    CREATE TABLE jobs (
        seq INTEGER PRIMARY KEY,
        job_id TEXT NOT NULL UNIQUE,
        status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
        actor TEXT NOT NULL,
        payload_json TEXT,
        result_json TEXT,
        error TEXT,
        attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND max_attempts),
        max_attempts INTEGER NOT NULL CHECK (max_attempts > 0),
        owner TEXT,
        lease_expires_at REAL,
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL,
        started_at REAL,
        finished_at REAL,
        CHECK ((status = 'running') = (owner IS NOT NULL)),
        CHECK ((status = 'running') = (lease_expires_at IS NOT NULL)),
        CHECK ((status IN ('queued', 'running')) = (payload_json IS NOT NULL)),
        CHECK ((status IN ('succeeded', 'failed', 'cancelled')) = (finished_at IS NOT NULL)),
        CHECK ((status = 'succeeded') = (result_json IS NOT NULL)),
        CHECK ((status = 'failed') = (error IS NOT NULL))
    )
    """,
    "CREATE INDEX jobs_queue ON jobs(status, seq)",
    "CREATE INDEX jobs_leases ON jobs(lease_expires_at) WHERE status = 'running'",
    """
    CREATE TABLE audit_events (
        event_id INTEGER PRIMARY KEY,
        job_id TEXT NOT NULL REFERENCES jobs(job_id),
        event TEXT NOT NULL,
        actor TEXT NOT NULL,
        at REAL NOT NULL,
        from_status TEXT,
        to_status TEXT NOT NULL,
        attempt INTEGER NOT NULL,
        reason TEXT
    )
    """,
    "CREATE INDEX audit_by_job ON audit_events(job_id, event_id)",
    """
    CREATE TABLE worker_health (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        heartbeat_at REAL NOT NULL
    )
    """,
)

_MIGRATION_2 = (
    "ALTER TABLE jobs ADD COLUMN submission_key TEXT",
    "ALTER TABLE jobs ADD COLUMN submission_digest TEXT",
    "CREATE UNIQUE INDEX jobs_submission ON jobs(actor, submission_key) WHERE submission_key IS NOT NULL",
    # V12 stored a prefix/suffix of the bearer token. Remove it before locking
    # the audit table; historic backups must still be handled as sensitive.
    """UPDATE jobs SET actor = substr(actor, 1, instr(actor, ':')) || 'legacy-redacted'
       WHERE actor GLOB '*:????…??' OR actor GLOB '*:????' AND substr(actor, -4) = '****'""",
    """UPDATE audit_events SET actor = substr(actor, 1, instr(actor, ':')) || 'legacy-redacted'
       WHERE actor GLOB '*:????…??' OR actor GLOB '*:????' AND substr(actor, -4) = '****'""",
    """CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_events
       BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END""",
    """CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_events
       BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END""",
)


def _utc(value: float | None) -> str | None:
    if value is None:
        return None
    return datetime.fromtimestamp(value, tz=timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _actor(value: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 128 or not value.isprintable():
        raise ValueError("actor must be a non-empty printable identifier of at most 128 characters")
    return value


def _encode(value: dict, limit: int, name: str) -> str:
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a JSON object")
    try:
        # ASCII output makes its byte size equal to len(text), including escapes.
        text = json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"), sort_keys=True)
    except (TypeError, ValueError, RecursionError, OverflowError):
        raise ValueError(f"{name} must be a JSON object") from None
    if len(text) > limit:
        raise ValueError(f"{name} exceeds {limit} encoded bytes")
    return text


def _summary(row: sqlite3.Row) -> dict:
    data = dict(row)
    for key in ("created_at", "updated_at", "started_at", "finished_at"):
        data[key] = _utc(data[key])
    return data


class Store:
    """Durable, FIFO assessment queue. Use a dedicated local SQLite file.

    The clock returns Unix seconds. Each claim has a fixed lease; the caller
    must keep its processor within that lease. Recovery can run a job more
    than once, so processors must be free of external side effects. Cancellation
    invalidates the claim but does not interrupt an already running callback.
    """

    def __init__(
        self,
        path: Path,
        *,
        clock: Callable[[], float] = time.time,
        lease_seconds: float = 300,
        max_attempts: int = 3,
        max_pending: int = 512,
    ) -> None:
        if not math.isfinite(lease_seconds) or lease_seconds <= 0:
            raise ValueError("lease_seconds must be finite and positive")
        if type(max_attempts) is not int or not 1 <= max_attempts <= 2**63 - 1:
            raise ValueError("max_attempts must be a positive SQLite integer")
        if type(max_pending) is not int or not 1 <= max_pending <= 10_000:
            raise ValueError("max_pending must be 1–10000")
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        self._clock = clock
        self._lease_seconds = lease_seconds
        self._max_attempts = max_attempts
        self._max_pending = max_pending
        self._initialize()

    def _initialize(self) -> None:
        with self._connect() as con:
            version = con.execute("PRAGMA user_version").fetchone()[0]
            if not 0 <= version <= _SCHEMA_VERSION:
                raise RuntimeError(f"unsupported passive job database schema version: {version}")
            journal = con.execute("PRAGMA journal_mode").fetchone()[0]
            if journal != "wal":
                deadline = time.monotonic() + 5.0
                while True:
                    try:
                        if con.execute("PRAGMA journal_mode = WAL").fetchone()[0] != "wal":
                            raise RuntimeError("SQLite assessment storage does not support WAL")
                        break
                    except sqlite3.OperationalError as exc:
                        if not sqlite_busy(exc) or time.monotonic() >= deadline:
                            raise
                        time.sleep(0.05)
            if version == _SCHEMA_VERSION:
                return
        with self._write() as con:
            version = con.execute("PRAGMA user_version").fetchone()[0]
            if not 0 <= version <= _SCHEMA_VERSION:
                raise RuntimeError(f"unsupported passive job database schema version: {version}")
            for step in range(version, _SCHEMA_VERSION):
                for sql in (_MIGRATION_1, _MIGRATION_2)[step]:
                    con.execute(sql)
                con.execute(f"PRAGMA user_version = {step + 1}")

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self.path, timeout=5.0, isolation_level=None)) as con:
            con.row_factory = sqlite3.Row
            con.execute("PRAGMA foreign_keys = ON")
            con.execute("PRAGMA synchronous = FULL")
            con.execute("PRAGMA trusted_schema = OFF")
            con.execute("PRAGMA secure_delete = ON")
            yield con

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        with self._connect() as con, con:
            con.execute("BEGIN IMMEDIATE")
            yield con

    @staticmethod
    def _record(
        con: sqlite3.Connection,
        *,
        job_id: str,
        event: str,
        actor: str,
        at: float,
        before: str | None,
        after: str,
        attempt: int,
        reason: str | None = None,
    ) -> None:
        con.execute(
            """
            INSERT INTO audit_events (job_id, event, actor, at, from_status, to_status, attempt, reason)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (job_id, event, actor, at, before, after, attempt, reason),
        )

    @staticmethod
    def _heartbeat(con: sqlite3.Connection, now: float) -> None:
        con.execute(
            """
            INSERT INTO worker_health (singleton, heartbeat_at) VALUES (1, ?)
            ON CONFLICT(singleton) DO UPDATE SET heartbeat_at = excluded.heartbeat_at
            """,
            (now,),
        )

    def submit(self, payload: dict, actor: str, *, idempotency_key: str | None = None) -> dict:
        actor = _actor(actor)
        encoded = _encode(payload, _PAYLOAD_LIMIT, "payload")
        key_hash = digest = None
        if idempotency_key is not None:
            if not _IDEMPOTENCY_KEY.fullmatch(idempotency_key):
                raise ValueError("Invalid idempotency key")
            key_hash = hashlib.sha256(idempotency_key.encode()).hexdigest()
            digest = hashlib.sha256(encoded.encode()).hexdigest()
        job_id = uuid.uuid4().hex
        with self._write() as con:
            if key_hash:
                previous = con.execute(
                    f"SELECT {_SUMMARY_COLUMNS}, submission_digest FROM jobs WHERE actor = ? AND submission_key = ?",
                    (actor, key_hash),
                ).fetchone()
                if previous:
                    if previous["submission_digest"] != digest:
                        raise IdempotencyConflict("Submission key is already associated with other evidence")
                    summary = _summary(previous)
                    del summary["submission_digest"]
                    return summary
            pending = con.execute("SELECT COUNT(*) FROM jobs WHERE status IN ('queued', 'running')").fetchone()[0]
            if pending >= self._max_pending:
                raise QueueFull("Pending assessment limit reached")
            now = self._clock()
            con.execute(
                """
                INSERT INTO jobs (job_id, status, actor, payload_json, max_attempts, created_at, updated_at,
                                  submission_key, submission_digest)
                VALUES (?, 'queued', ?, ?, ?, ?, ?, ?, ?)
                """,
                (job_id, actor, encoded, self._max_attempts, now, now, key_hash, digest),
            )
            self._record(
                con, job_id=job_id, event="submitted", actor=actor, at=now,
                before=None, after="queued", attempt=0,
            )
            return _summary(con.execute(f"SELECT {_SUMMARY_COLUMNS} FROM jobs WHERE job_id = ?", (job_id,)).fetchone())

    def list(self) -> list[dict]:
        """Return at most 100 summaries, most recently submitted first."""
        with self._connect() as con:
            rows = con.execute(f"SELECT {_SUMMARY_COLUMNS} FROM jobs ORDER BY seq DESC LIMIT ?", (_LIST_LIMIT,))
            return [_summary(row) for row in rows]

    @contextmanager
    def dashboard_snapshot(self) -> Iterator[tuple[dict, list[dict], Iterator]]:
        """Read all-time counts and a bounded report window from one snapshot."""
        now = self._clock()
        with self._connect() as con:
            con.execute("BEGIN")
            counts = dict(con.execute(
                "SELECT COUNT(*) AS total, COUNT(CASE WHEN status = 'succeeded' THEN 1 END) AS published, "
                "COUNT(CASE WHEN status = 'succeeded' AND finished_at BETWEEN ? AND ? THEN 1 END) AS completed_30d "
                "FROM jobs", (now - 30 * 86400, now),
            ).fetchone())
            recent = [_summary(row) for row in con.execute(
                f"SELECT {_SUMMARY_COLUMNS} FROM jobs ORDER BY seq DESC LIMIT 10"
            )]
            reports = con.execute(
                "SELECT job_id, created_at, started_at, finished_at, result_json FROM jobs WHERE status = 'succeeded' "
                "ORDER BY seq DESC LIMIT 25"
            )
            yield counts, recent, iter(reports)

    def get(self, job_id: str) -> dict | None:
        """Return a summary plus `result` (null unless succeeded), never the stored input."""
        with self._connect() as con:
            row = con.execute(
                f"SELECT {_SUMMARY_COLUMNS}, result_json FROM jobs WHERE job_id = ?", (job_id,)
            ).fetchone()
        if row is None:
            return None
        data = _summary(row)
        encoded = data.pop("result_json")
        return {**data, "result": None if encoded is None else json.loads(encoded)}

    def cancel(self, job_id: str, actor: str) -> dict | None:
        """Cancel queued or running work; leave terminal states unchanged."""
        actor = _actor(actor)
        with self._write() as con:
            row = con.execute(f"SELECT {_SUMMARY_COLUMNS} FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            if row is None:
                return None
            if row["status"] in _TERMINAL:
                return _summary(row)
            now = self._clock()
            con.execute(
                """
                UPDATE jobs SET status = 'cancelled', payload_json = NULL, owner = NULL,
                    lease_expires_at = NULL, updated_at = ?, finished_at = ?
                WHERE job_id = ?
                """,
                (now, now, job_id),
            )
            self._record(
                con, job_id=job_id, event="cancelled", actor=actor, at=now,
                before=row["status"], after="cancelled", attempt=row["attempts"],
            )
            return _summary(con.execute(f"SELECT {_SUMMARY_COLUMNS} FROM jobs WHERE job_id = ?", (job_id,)).fetchone())

    def _recover(self, con: sqlite3.Connection, now: float) -> None:
        expired = con.execute(
            """
            SELECT job_id, attempts, max_attempts FROM jobs
            WHERE status = 'running' AND lease_expires_at <= ?
            ORDER BY lease_expires_at, seq
            """,
            (now,),
        ).fetchall()
        for row in expired:
            job_id, attempts, max_attempts = row
            exhausted = attempts >= max_attempts
            status = "failed" if exhausted else "queued"
            con.execute(
                """
                UPDATE jobs SET status = ?, owner = NULL, lease_expires_at = NULL, updated_at = ?,
                    finished_at = ?, error = ?,
                    payload_json = CASE WHEN ? = 'failed' THEN NULL ELSE payload_json END
                WHERE job_id = ?
                """,
                (
                    status, now, now if exhausted else None, "lease_expired" if exhausted else None, status, job_id,
                ),
            )
            self._record(
                con, job_id=job_id, event="failed" if exhausted else "requeued", actor="worker", at=now,
                before="running", after=status, attempt=attempts, reason="lease_expired",
            )

    def work_once(self, process: Callable[[dict], dict]) -> bool:
        """Poll, recover expired claims, and call `process` for at most one job.

        True means a callback was attempted, even if it failed or lost its
        claim. False means no job was claimed. A processor exception is terminal
        and only a fixed error code is persisted; expired leases alone retry.
        """
        with self._write() as con:
            now = self._clock()
            self._heartbeat(con, now)
            self._recover(con, now)
            row = con.execute(
                "SELECT job_id, payload_json, attempts FROM jobs WHERE status = 'queued' ORDER BY seq LIMIT 1"
            ).fetchone()
            if row is None:
                return False
            job_id, payload_json, attempts = row
            attempt = attempts + 1
            owner = uuid.uuid4().hex
            con.execute(
                """
                UPDATE jobs SET status = 'running', owner = ?, lease_expires_at = ?, attempts = ?,
                    started_at = ?, updated_at = ?
                WHERE job_id = ?
                """,
                (owner, now + self._lease_seconds, attempt, now, now, job_id),
            )
            self._record(
                con, job_id=job_id, event="claimed", actor="worker", at=now,
                before="queued", after="running", attempt=attempt,
            )

        # Never keep a database transaction open while running caller code.
        encoded_result = None
        error = None
        try:
            result = process(json.loads(payload_json))
        except Exception:
            error = "processing_failed"
        else:
            try:
                encoded_result = _encode(result, _RESULT_LIMIT, "result")
            except ValueError:
                error = "invalid_result"

        status = "failed" if error else "succeeded"
        with self._write() as con:
            now = self._clock()
            published = con.execute(
                """
                UPDATE jobs SET status = ?, result_json = ?, error = ?, payload_json = NULL,
                    owner = NULL, lease_expires_at = NULL, updated_at = ?, finished_at = ?
                WHERE job_id = ? AND status = 'running' AND owner = ? AND lease_expires_at > ?
                """,
                (status, encoded_result, error, now, now, job_id, owner, now),
            ).rowcount
            if published:
                self._record(
                    con, job_id=job_id, event=status, actor="worker", at=now,
                    before="running", after=status, attempt=attempt, reason=error,
                )
                self._heartbeat(con, now)
        if published:
            LOG.log(logging.WARNING if error else logging.INFO,
                    "event=assessment_finished job_id=%s attempt=%d status=%s error=%s", job_id, attempt, status,
                    error or "-")
        return True

    def audit(self, job_id: str | None = None) -> list[dict]:
        """Return up to 200 events, newest first, with fixed structured details."""
        with self._connect() as con:
            sql = """
                SELECT event_id, job_id, event, actor, at, from_status, to_status, attempt, reason
                FROM audit_events
            """
            rows = con.execute(
                sql + " ORDER BY event_id DESC LIMIT ?" if job_id is None
                else sql + " WHERE job_id = ? ORDER BY event_id DESC LIMIT ?",
                (_AUDIT_LIMIT,) if job_id is None else (job_id, _AUDIT_LIMIT),
            ).fetchall()
        events = []
        for row in rows:
            data = dict(row)
            details = {"attempt": data.pop("attempt"), "reason": data.pop("reason")}
            data["at"] = _utc(data["at"])
            events.append({**data, "details": details})
        return events

    def health(self) -> dict:
        """Read the last worker poll or successful state publish, even if idle."""
        with self._connect() as con:
            row = con.execute("SELECT heartbeat_at FROM worker_health WHERE singleton = 1").fetchone()
        return {"schema_version": _SCHEMA_VERSION, "worker_heartbeat_at": _utc(row[0] if row else None)}


def sqlite_busy(exc: sqlite3.OperationalError) -> bool:
    code = getattr(exc, "sqlite_errorcode", None)
    return code is not None and (code & 0xFF) in {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED}
