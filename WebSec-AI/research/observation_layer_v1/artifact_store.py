"""Immutable content-addressed artifact store (Task 7.2)."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import BinaryIO, Iterator

from research.observation_layer_v1.paths import assert_not_sealed, ensure_layout
from research.observation_layer_v1.schemas import ALLOWED_MEDIA_TYPES, ArtifactManifest, utc_now


class ArtifactStoreError(Exception):
    pass


class ArtifactIntegrityError(ArtifactStoreError):
    pass


class ArtifactImmutableError(ArtifactStoreError):
    pass


class UnsupportedMediaTypeError(ArtifactStoreError):
    pass


def _cas_paths(root: Path, sha256: str) -> tuple[Path, Path]:
    h = sha256.lower()
    directory = root / "cas" / h[:2] / h[2:4]
    blob = directory / h
    manifest = directory / f"{h}.manifest.json"
    return blob, manifest


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, *, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sha256_stream(stream: BinaryIO, *, chunk_size: int = 1024 * 1024) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            break
        h.update(chunk)
        total += len(chunk)
    return h.hexdigest(), total


class ArtifactStore:
    def __init__(self, root: Path | None = None):
        self.root = ensure_layout(root)
        assert_not_sealed(self.root)

    def artifact_ref_for(self, sha256: str) -> str:
        h = sha256.lower().removeprefix("sha256:")
        return f"cas:sha256:{h}"

    def resolve_ref(self, artifact_ref: str) -> Path:
        ref = artifact_ref.strip()
        if ref.startswith("cas:sha256:"):
            h = ref.split(":", 2)[-1].lower()
        elif len(ref) == 64 and all(c in "0123456789abcdef" for c in ref.lower()):
            h = ref.lower()
        else:
            raise ArtifactStoreError(f"unknown_artifact_ref:{artifact_ref}")
        blob, _ = _cas_paths(self.root, h)
        return blob

    def exists(self, sha256: str) -> bool:
        blob, manifest = _cas_paths(self.root, sha256.lower())
        return blob.is_file() and manifest.is_file()

    def put_bytes(
        self,
        data: bytes,
        *,
        media_type: str = "application/json",
        encoding: str | None = "utf-8",
        assessment_id: str | None = None,
        execution_id: str | None = None,
        tool_id: str | None = None,
        provenance: dict | None = None,
        allow_existing: bool = True,
    ) -> ArtifactManifest:
        mt = (media_type or "").strip().lower()
        if mt not in ALLOWED_MEDIA_TYPES:
            raise UnsupportedMediaTypeError(f"unsupported_media_type:{mt}")

        digest = sha256_bytes(data)
        blob, manifest_path = _cas_paths(self.root, digest)
        blob.parent.mkdir(parents=True, exist_ok=True)
        ref = self.artifact_ref_for(digest)

        if blob.exists():
            if not allow_existing:
                raise ArtifactImmutableError(f"artifact_exists:{digest}")
            # Immutable: refuse content mutation; return existing if identical.
            existing_hash = sha256_file(blob)
            if existing_hash != digest:
                raise ArtifactIntegrityError(f"cas_collision_mismatch:{digest}")
            if manifest_path.is_file():
                return ArtifactManifest.model_validate_json(manifest_path.read_text(encoding="utf-8"))
            # Repair missing manifest for identical blob
            manifest = ArtifactManifest(
                artifact_ref=ref,
                sha256=digest,
                byte_size=len(data),
                media_type=mt,
                encoding=encoding,
                created_at=utc_now(),
                assessment_id=assessment_id,
                execution_id=execution_id,
                tool_id=tool_id,
                provenance=provenance or {},
            )
            self._atomic_write_text(manifest_path, manifest.model_dump_json(indent=2))
            return manifest

        # Atomic commit via temp file in same directory
        fd, tmp_name = tempfile.mkstemp(prefix=f".{digest}.", suffix=".tmp", dir=str(blob.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            # Verify before rename
            if sha256_file(tmp_path) != digest:
                raise ArtifactIntegrityError("write_hash_mismatch")
            os.replace(tmp_path, blob)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise

        manifest = ArtifactManifest(
            artifact_ref=ref,
            sha256=digest,
            byte_size=len(data),
            media_type=mt,
            encoding=encoding,
            created_at=utc_now(),
            assessment_id=assessment_id,
            execution_id=execution_id,
            tool_id=tool_id,
            provenance=provenance or {},
        )
        self._atomic_write_text(manifest_path, manifest.model_dump_json(indent=2))
        return manifest

    def put_file(
        self,
        path: Path,
        *,
        media_type: str = "application/octet-stream",
        encoding: str | None = None,
        assessment_id: str | None = None,
        execution_id: str | None = None,
        tool_id: str | None = None,
        provenance: dict | None = None,
        chunk_size: int = 1024 * 1024,
    ) -> ArtifactManifest:
        """Store large file without loading entirely into memory (stream hash + copy)."""
        mt = (media_type or "").strip().lower()
        if mt not in ALLOWED_MEDIA_TYPES:
            raise UnsupportedMediaTypeError(f"unsupported_media_type:{mt}")

        digest = sha256_file(path, chunk_size=chunk_size)
        blob, manifest_path = _cas_paths(self.root, digest)
        blob.parent.mkdir(parents=True, exist_ok=True)
        ref = self.artifact_ref_for(digest)
        size = path.stat().st_size

        if blob.exists():
            if sha256_file(blob, chunk_size=chunk_size) != digest:
                raise ArtifactIntegrityError(f"cas_collision_mismatch:{digest}")
            if manifest_path.is_file():
                return ArtifactManifest.model_validate_json(manifest_path.read_text(encoding="utf-8"))

        fd, tmp_name = tempfile.mkstemp(prefix=f".{digest}.", suffix=".tmp", dir=str(blob.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as out_fh, path.open("rb") as in_fh:
                while True:
                    chunk = in_fh.read(chunk_size)
                    if not chunk:
                        break
                    out_fh.write(chunk)
                out_fh.flush()
                os.fsync(out_fh.fileno())
            if sha256_file(tmp_path, chunk_size=chunk_size) != digest:
                raise ArtifactIntegrityError("write_hash_mismatch")
            os.replace(tmp_path, blob)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise

        manifest = ArtifactManifest(
            artifact_ref=ref,
            sha256=digest,
            byte_size=size,
            media_type=mt,
            encoding=encoding,
            assessment_id=assessment_id,
            execution_id=execution_id,
            tool_id=tool_id,
            provenance=provenance or {},
        )
        self._atomic_write_text(manifest_path, manifest.model_dump_json(indent=2))
        return manifest

    def get_bytes(self, artifact_ref: str, *, verify: bool = True) -> bytes:
        blob = self.resolve_ref(artifact_ref)
        if not blob.is_file():
            raise ArtifactStoreError(f"artifact_not_found:{artifact_ref}")
        data = blob.read_bytes()
        if verify:
            expected = artifact_ref.split(":")[-1].lower()
            actual = sha256_bytes(data)
            if actual != expected:
                raise ArtifactIntegrityError(
                    f"integrity_mismatch expected={expected} actual={actual}"
                )
        return data

    def open_stream(self, artifact_ref: str, *, verify: bool = True) -> tuple[Path, ArtifactManifest]:
        """Return path for streaming reads; optionally verify hash first (full scan)."""
        manifest = self.get_manifest(artifact_ref)
        blob = self.resolve_ref(artifact_ref)
        if not blob.is_file():
            raise ArtifactStoreError(f"artifact_not_found:{artifact_ref}")
        if verify:
            actual = sha256_file(blob)
            if actual != manifest.sha256:
                raise ArtifactIntegrityError(
                    f"integrity_mismatch expected={manifest.sha256} actual={actual}"
                )
        return blob, manifest

    def get_manifest(self, artifact_ref: str) -> ArtifactManifest:
        h = artifact_ref.split(":")[-1].lower()
        _, manifest_path = _cas_paths(self.root, h)
        if not manifest_path.is_file():
            raise ArtifactStoreError(f"manifest_not_found:{artifact_ref}")
        return ArtifactManifest.model_validate_json(manifest_path.read_text(encoding="utf-8"))

    def verify(self, artifact_ref: str) -> dict:
        manifest = self.get_manifest(artifact_ref)
        blob = self.resolve_ref(artifact_ref)
        actual = sha256_file(blob)
        ok = actual == manifest.sha256
        return {
            "ok": ok,
            "artifact_ref": artifact_ref,
            "expected_sha256": manifest.sha256,
            "actual_sha256": actual,
            "byte_size": manifest.byte_size,
            "media_type": manifest.media_type,
        }

    def list_metadata(self, *, limit: int = 100) -> list[dict]:
        out: list[dict] = []
        cas = self.root / "cas"
        if not cas.is_dir():
            return out
        for manifest in sorted(cas.rglob("*.manifest.json")):
            try:
                m = ArtifactManifest.model_validate_json(manifest.read_text(encoding="utf-8"))
                out.append(m.model_dump())
            except Exception:  # noqa: BLE001
                out.append({"error": "invalid_manifest", "path": str(manifest)})
            if len(out) >= limit:
                break
        return out

    def _atomic_write_text(self, path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, path)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise
