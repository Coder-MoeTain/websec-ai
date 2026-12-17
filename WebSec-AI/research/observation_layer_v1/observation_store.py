"""Normalized observation persistence + search index (Task 7.2)."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import os
from pathlib import Path
from typing import Any, Iterator

from research.observation_layer_v1.paths import assert_not_sealed, ensure_layout
from research.observation_layer_v1.schemas import ObservationRecord


class ObservationStoreError(Exception):
    pass


class ObservationStore:
    def __init__(self, root: Path | None = None):
        self.root = ensure_layout(root)
        assert_not_sealed(self.root)
        self.db_path = self.root / "index" / "observations.sqlite3"
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS observations (
                    observation_id TEXT PRIMARY KEY,
                    assessment_id TEXT NOT NULL,
                    execution_id TEXT NOT NULL,
                    tool_id TEXT NOT NULL,
                    observation_type TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    artifact_ref TEXT NOT NULL,
                    artifact_sha256 TEXT NOT NULL,
                    execution_status TEXT NOT NULL,
                    idempotency_key TEXT,
                    is_mock INTEGER NOT NULL DEFAULT 0,
                    payload_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_obs_assessment ON observations(assessment_id, timestamp)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_obs_tool ON observations(tool_id, timestamp)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_obs_type ON observations(observation_type, timestamp)"
            )
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_obs_idem ON observations(idempotency_key) "
                "WHERE idempotency_key IS NOT NULL AND idempotency_key != ''"
            )
            conn.commit()

    def _obs_path(self, assessment_id: str, observation_id: str) -> Path:
        return self.root / "assessments" / assessment_id / "observations" / f"{observation_id}.json"

    def put(self, record: ObservationRecord, *, idempotency_key: str | None = None) -> ObservationRecord:
        ObservationRecord.model_validate(record.model_dump())  # re-validate
        path = self._obs_path(record.assessment_id, record.observation_id)
        if path.exists():
            existing = ObservationRecord.model_validate_json(path.read_text(encoding="utf-8"))
            if existing.artifact_sha256 != record.artifact_sha256:
                raise ObservationStoreError("observation_id_conflict_hash_mismatch")
            return existing

        path.parent.mkdir(parents=True, exist_ok=True)
        payload = record.model_dump_json(indent=2)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{record.observation_id}.", suffix=".tmp", dir=str(path.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, path)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise

        key = idempotency_key or (record.provenance.idempotency_key if record.provenance else None)
        with self._connect() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO observations (
                        observation_id, assessment_id, execution_id, tool_id, observation_type,
                        timestamp, artifact_ref, artifact_sha256, execution_status, idempotency_key,
                        is_mock, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.observation_id,
                        record.assessment_id,
                        record.execution_id,
                        record.tool_id,
                        record.observation_type,
                        record.timestamp,
                        record.raw_artifact_ref,
                        record.artifact_sha256,
                        record.execution_status.value if hasattr(record.execution_status, "value") else str(record.execution_status),
                        key,
                        1 if record.is_mock else 0,
                        payload,
                    ),
                )
                conn.commit()
            except sqlite3.IntegrityError as exc:
                # Unique idempotency or primary key race — return existing
                if key:
                    row = conn.execute(
                        "SELECT payload_json FROM observations WHERE idempotency_key = ?",
                        (key,),
                    ).fetchone()
                    if row:
                        return ObservationRecord.model_validate_json(row["payload_json"])
                row = conn.execute(
                    "SELECT payload_json FROM observations WHERE observation_id = ?",
                    (record.observation_id,),
                ).fetchone()
                if row:
                    return ObservationRecord.model_validate_json(row["payload_json"])
                raise ObservationStoreError(f"insert_conflict:{exc}") from exc
        return record

    def get(self, observation_id: str) -> ObservationRecord:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json, assessment_id FROM observations WHERE observation_id = ?",
                (observation_id,),
            ).fetchone()
        if row:
            return ObservationRecord.model_validate_json(row["payload_json"])
        # Fallback scan filesystem
        assessments = self.root / "assessments"
        if assessments.is_dir():
            for path in assessments.glob(f"*/observations/{observation_id}.json"):
                return ObservationRecord.model_validate_json(path.read_text(encoding="utf-8"))
        raise ObservationStoreError(f"observation_not_found:{observation_id}")

    def get_by_idempotency_key(self, key: str) -> ObservationRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM observations WHERE idempotency_key = ?",
                (key,),
            ).fetchone()
        if not row:
            return None
        return ObservationRecord.model_validate_json(row["payload_json"])

    def search(
        self,
        *,
        assessment_id: str | None = None,
        tool_id: str | None = None,
        observation_type: str | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[ObservationRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if assessment_id:
            clauses.append("assessment_id = ?")
            params.append(assessment_id)
        if tool_id:
            clauses.append("tool_id = ?")
            params.append(tool_id)
        if observation_type:
            clauses.append("observation_type = ?")
            params.append(observation_type)
        if time_from:
            clauses.append("timestamp >= ?")
            params.append(time_from)
        if time_to:
            clauses.append("timestamp <= ?")
            params.append(time_to)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = (
            f"SELECT payload_json FROM observations{where} "
            "ORDER BY timestamp DESC LIMIT ? OFFSET ?"
        )
        params.extend([limit, offset])
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [ObservationRecord.model_validate_json(r["payload_json"]) for r in rows]
