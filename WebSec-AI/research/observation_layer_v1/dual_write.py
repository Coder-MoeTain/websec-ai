"""Dual-write coordinator: artifact + observation with recovery (Task 7.2)."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from research.observation_layer_v1.artifact_store import (
    ArtifactIntegrityError,
    ArtifactStore,
    UnsupportedMediaTypeError,
)
from research.observation_layer_v1.observation_store import ObservationStore, ObservationStoreError
from research.observation_layer_v1.paths import ensure_layout
from research.observation_layer_v1.schemas import (
    DualWriteReceipt,
    DualWriteRequest,
    DualWriteStatus,
    ObservationRecord,
    Provenance,
    ExecutionStatus,
    new_id,
    utc_now,
)


def compute_idempotency_key(
    *,
    assessment_id: str,
    tool_id: str,
    request_hash: str | None,
    content_sha256: str,
    execution_id: str | None = None,
) -> str:
    material = "|".join(
        [
            assessment_id,
            execution_id or "",
            tool_id,
            request_hash or "",
            content_sha256,
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


class DualWriteCoordinator:
    def __init__(self, root: Path | None = None):
        self.root = ensure_layout(root)
        self.artifacts = ArtifactStore(self.root)
        self.observations = ObservationStore(self.root)
        self.journals = self.root / "journals"
        self.journals.mkdir(parents=True, exist_ok=True)

    def _journal_path(self, key: str) -> Path:
        return self.journals / f"{key}.json"

    def _write_journal(self, key: str, payload: dict[str, Any]) -> Path:
        path = self._journal_path(key)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{key}.", suffix=".tmp", dir=str(self.journals))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, ensure_ascii=False)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, path)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise
        return path

    def dual_write(self, request: DualWriteRequest) -> DualWriteReceipt:
        try:
            # Validate media type early via a dry construct path
            raw = request.raw_bytes
            content_sha = hashlib.sha256(raw).hexdigest()
            exec_id = request.execution_id or new_id("exec")
            req_hash = request.provenance.request_hash
            idem = request.idempotency_key or compute_idempotency_key(
                assessment_id=request.assessment_id,
                tool_id=request.tool_id,
                request_hash=req_hash,
                content_sha256=content_sha,
                execution_id=exec_id if request.execution_id else None,
            )

            # Idempotent replay
            existing = self.observations.get_by_idempotency_key(idem)
            if existing is not None:
                verify = self.artifacts.verify(existing.raw_artifact_ref)
                if not verify["ok"]:
                    return DualWriteReceipt(
                        status=DualWriteStatus.INTEGRITY_MISMATCH,
                        assessment_id=request.assessment_id,
                        execution_id=existing.execution_id,
                        observation_id=existing.observation_id,
                        artifact_ref=existing.raw_artifact_ref,
                        artifact_sha256=existing.artifact_sha256,
                        idempotency_key=idem,
                        verified_retrievable=False,
                        errors=["idempotent_replay_integrity_mismatch"],
                    )
                return DualWriteReceipt(
                    status=DualWriteStatus.IDEMPOTENT_REPLAY,
                    assessment_id=existing.assessment_id,
                    execution_id=existing.execution_id,
                    observation_id=existing.observation_id,
                    artifact_ref=existing.raw_artifact_ref,
                    artifact_sha256=existing.artifact_sha256,
                    idempotency_key=idem,
                    verified_retrievable=True,
                )

            journal = {
                "phase": "started",
                "idempotency_key": idem,
                "assessment_id": request.assessment_id,
                "execution_id": exec_id,
                "tool_id": request.tool_id,
                "content_sha256": content_sha,
                "updated_at": utc_now(),
            }
            jpath = self._write_journal(idem, journal)

            # 1) Persist artifact
            try:
                manifest = self.artifacts.put_bytes(
                    raw,
                    media_type=request.media_type,
                    encoding=request.encoding,
                    assessment_id=request.assessment_id,
                    execution_id=exec_id,
                    tool_id=request.tool_id,
                    provenance={
                        "producer": request.provenance.producer,
                        "idempotency_key": idem,
                    },
                )
            except UnsupportedMediaTypeError as exc:
                journal["phase"] = "failed_media_type"
                journal["error"] = str(exc)
                self._write_journal(idem, journal)
                return DualWriteReceipt(
                    status=DualWriteStatus.FAILED,
                    assessment_id=request.assessment_id,
                    execution_id=exec_id,
                    idempotency_key=idem,
                    errors=[str(exc)],
                    journal_path=str(jpath),
                )

            journal["phase"] = "artifact_committed"
            journal["artifact_ref"] = manifest.artifact_ref
            journal["artifact_sha256"] = manifest.sha256
            self._write_journal(idem, journal)

            # Verify artifact retrievable
            v = self.artifacts.verify(manifest.artifact_ref)
            if not v["ok"]:
                journal["phase"] = "artifact_integrity_failed"
                self._write_journal(idem, journal)
                return DualWriteReceipt(
                    status=DualWriteStatus.INTEGRITY_MISMATCH,
                    assessment_id=request.assessment_id,
                    execution_id=exec_id,
                    artifact_ref=manifest.artifact_ref,
                    artifact_sha256=manifest.sha256,
                    idempotency_key=idem,
                    errors=["artifact_verify_failed_after_write"],
                    journal_path=str(jpath),
                )

            obs_id = request.observation_id or new_id("obs")
            prov = request.provenance.model_copy(deep=True)
            prov.idempotency_key = idem

            record = ObservationRecord(
                observation_id=obs_id,
                assessment_id=request.assessment_id,
                execution_id=exec_id,
                tool_id=request.tool_id,
                tool_version=request.tool_version,
                observation_type=request.observation_type,
                target_reference=request.target_reference,
                normalized_data=request.normalized_data,
                raw_artifact_ref=manifest.artifact_ref,
                artifact_sha256=manifest.sha256,
                execution_status=request.execution_status,
                provenance=prov,
                confidence=request.confidence,
                errors=list(request.errors),
                limitations=list(request.limitations),
                summary=request.summary,
                is_mock=request.is_mock,
                is_rag_derived=request.is_rag_derived,
                media_type=manifest.media_type,
            )

            try:
                stored = self.observations.put(record, idempotency_key=idem)
            except Exception as exc:  # noqa: BLE001
                journal["phase"] = "observation_failed"
                journal["error"] = f"{type(exc).__name__}: {exc}"
                journal["orphan_artifact_ref"] = manifest.artifact_ref
                self._write_journal(idem, journal)
                # Mark orphan
                orphan_dir = self.root / "orphans"
                orphan_dir.mkdir(parents=True, exist_ok=True)
                (orphan_dir / f"{idem}.json").write_text(
                    json.dumps(journal, indent=2),
                    encoding="utf-8",
                )
                return DualWriteReceipt(
                    status=DualWriteStatus.PARTIAL_ARTIFACT_ONLY,
                    assessment_id=request.assessment_id,
                    execution_id=exec_id,
                    artifact_ref=manifest.artifact_ref,
                    artifact_sha256=manifest.sha256,
                    idempotency_key=idem,
                    verified_retrievable=False,
                    errors=[f"observation_persist_failed:{exc}"],
                    journal_path=str(jpath),
                    limitations=["orphan_artifact_recorded_for_reconciliation"],
                )

            # Final bilateral verification
            try:
                again = self.observations.get(stored.observation_id)
                art_ok = self.artifacts.verify(again.raw_artifact_ref)["ok"]
                link_ok = again.artifact_sha256 == manifest.sha256 and again.raw_artifact_ref == manifest.artifact_ref
            except Exception as exc:  # noqa: BLE001
                journal["phase"] = "verify_failed"
                journal["error"] = str(exc)
                self._write_journal(idem, journal)
                return DualWriteReceipt(
                    status=DualWriteStatus.FAILED,
                    assessment_id=request.assessment_id,
                    execution_id=exec_id,
                    observation_id=stored.observation_id,
                    artifact_ref=manifest.artifact_ref,
                    artifact_sha256=manifest.sha256,
                    idempotency_key=idem,
                    verified_retrievable=False,
                    errors=[f"post_write_verify_failed:{exc}"],
                    journal_path=str(jpath),
                )

            if not (art_ok and link_ok):
                return DualWriteReceipt(
                    status=DualWriteStatus.INTEGRITY_MISMATCH,
                    assessment_id=request.assessment_id,
                    execution_id=exec_id,
                    observation_id=stored.observation_id,
                    artifact_ref=manifest.artifact_ref,
                    artifact_sha256=manifest.sha256,
                    idempotency_key=idem,
                    verified_retrievable=False,
                    errors=["post_write_link_or_integrity_failed"],
                    journal_path=str(jpath),
                )

            journal["phase"] = "committed"
            journal["observation_id"] = stored.observation_id
            journal["verified"] = True
            self._write_journal(idem, journal)

            return DualWriteReceipt(
                status=DualWriteStatus.SUCCESS,
                assessment_id=stored.assessment_id,
                execution_id=stored.execution_id,
                observation_id=stored.observation_id,
                artifact_ref=manifest.artifact_ref,
                artifact_sha256=manifest.sha256,
                idempotency_key=idem,
                verified_retrievable=True,
                journal_path=str(jpath),
            )
        except Exception as exc:  # noqa: BLE001
            return DualWriteReceipt(
                status=DualWriteStatus.FAILED,
                assessment_id=request.assessment_id,
                execution_id=request.execution_id or "unknown",
                idempotency_key=request.idempotency_key or "unknown",
                errors=[f"{type(exc).__name__}: {exc}"],
            )

    def recover_partial(self, idempotency_key: str, request: DualWriteRequest | None = None) -> DualWriteReceipt:
        """Complete observation side when artifact already committed (orphan recovery)."""
        existing = self.observations.get_by_idempotency_key(idempotency_key)
        if existing is not None:
            return DualWriteReceipt(
                status=DualWriteStatus.IDEMPOTENT_REPLAY,
                assessment_id=existing.assessment_id,
                execution_id=existing.execution_id,
                observation_id=existing.observation_id,
                artifact_ref=existing.raw_artifact_ref,
                artifact_sha256=existing.artifact_sha256,
                idempotency_key=idempotency_key,
                verified_retrievable=True,
            )

        jpath = self._journal_path(idempotency_key)
        if not jpath.is_file():
            orphan = self.root / "orphans" / f"{idempotency_key}.json"
            if orphan.is_file():
                jpath = orphan
            else:
                return DualWriteReceipt(
                    status=DualWriteStatus.FAILED,
                    assessment_id=request.assessment_id if request else "unknown",
                    execution_id="unknown",
                    idempotency_key=idempotency_key,
                    errors=["no_journal_for_recovery"],
                )

        journal = json.loads(jpath.read_text(encoding="utf-8"))
        artifact_ref = journal.get("artifact_ref") or journal.get("orphan_artifact_ref")
        if not artifact_ref:
            return DualWriteReceipt(
                status=DualWriteStatus.FAILED,
                assessment_id=journal.get("assessment_id", "unknown"),
                execution_id=journal.get("execution_id", "unknown"),
                idempotency_key=idempotency_key,
                errors=["journal_missing_artifact_ref"],
            )

        v = self.artifacts.verify(artifact_ref)
        if not v["ok"]:
            return DualWriteReceipt(
                status=DualWriteStatus.INTEGRITY_MISMATCH,
                assessment_id=journal.get("assessment_id", "unknown"),
                execution_id=journal.get("execution_id", "unknown"),
                artifact_ref=artifact_ref,
                artifact_sha256=v.get("actual_sha256"),
                idempotency_key=idempotency_key,
                errors=["orphan_artifact_integrity_failed"],
            )

        if request is None:
            # Minimal recovery observation from journal + empty normalized
            request = DualWriteRequest(
                assessment_id=journal["assessment_id"],
                execution_id=journal.get("execution_id"),
                tool_id=journal.get("tool_id", "unknown"),
                raw_bytes=b"",  # not re-written
                media_type="application/json",
                provenance=Provenance(producer="recover_partial", idempotency_key=idempotency_key),
                normalized_data={"recovered": True},
                limitations=["recovered_from_orphan_journal"],
                idempotency_key=idempotency_key,
            )

        manifest = self.artifacts.get_manifest(artifact_ref)
        obs_id = new_id("obs")
        record = ObservationRecord(
            observation_id=obs_id,
            assessment_id=journal["assessment_id"],
            execution_id=journal.get("execution_id") or new_id("exec"),
            tool_id=journal.get("tool_id") or request.tool_id,
            tool_version=request.tool_version,
            observation_type=request.observation_type,
            target_reference=request.target_reference,
            normalized_data=request.normalized_data or {"recovered": True},
            raw_artifact_ref=manifest.artifact_ref,
            artifact_sha256=manifest.sha256,
            execution_status=request.execution_status,
            provenance=Provenance(
                producer=request.provenance.producer,
                sources=request.provenance.sources,
                request_hash=request.provenance.request_hash,
                idempotency_key=idempotency_key,
            ),
            confidence=request.confidence,
            errors=list(request.errors),
            limitations=list(request.limitations) + ["recovered_from_partial_write"],
            summary=request.summary,
            is_mock=request.is_mock,
            is_rag_derived=request.is_rag_derived,
            media_type=manifest.media_type,
        )
        stored = self.observations.put(record, idempotency_key=idempotency_key)
        journal["phase"] = "recovered"
        journal["observation_id"] = stored.observation_id
        self._write_journal(idempotency_key, journal)
        orphan = self.root / "orphans" / f"{idempotency_key}.json"
        if orphan.is_file():
            orphan.unlink(missing_ok=True)

        return DualWriteReceipt(
            status=DualWriteStatus.SUCCESS,
            assessment_id=stored.assessment_id,
            execution_id=stored.execution_id,
            observation_id=stored.observation_id,
            artifact_ref=manifest.artifact_ref,
            artifact_sha256=manifest.sha256,
            idempotency_key=idempotency_key,
            verified_retrievable=True,
            limitations=["recovered_from_partial_write"],
        )

    def list_incomplete(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for path in sorted(self.journals.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except Exception as exc:  # noqa: BLE001
                out.append({"path": str(path), "error": str(exc)})
                continue
            if data.get("phase") != "committed":
                out.append(data)
        for path in sorted((self.root / "orphans").glob("*.json")):
            try:
                out.append(json.loads(path.read_text(encoding="utf-8")))
            except Exception as exc:  # noqa: BLE001
                out.append({"path": str(path), "error": str(exc)})
        return out

    def reconcile_orphans(self) -> dict[str, Any]:
        results = []
        for item in list(self.list_incomplete()):
            key = item.get("idempotency_key")
            if not key:
                continue
            if item.get("phase") in {"artifact_committed", "observation_failed"} or item.get("orphan_artifact_ref"):
                receipt = self.recover_partial(key)
                results.append(receipt.model_dump())
        return {"reconciled": len(results), "results": results}
