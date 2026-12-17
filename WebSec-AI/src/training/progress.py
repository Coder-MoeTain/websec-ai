"""Atomic training progress snapshots for the research console.

Training writes here. The web layer only reads. Partial JSON is avoided by
writing to a temporary file and replacing.

On Windows, ``os.replace`` can raise ``WinError 5`` (Access is denied) when the
destination is briefly locked by a reader, AV scanner, or indexer. Writes retry
and fall back to an in-place rewrite so training is not aborted by progress I/O.
"""

from __future__ import annotations

import json
import os
import stat
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.paths import REPORTS_DIR, ensure_dirs

WEB_DIR = REPORTS_DIR / "web"
PROGRESS_PATH = WEB_DIR / "train_progress.json"
HISTORY_PATH = WEB_DIR / "train_history.jsonl"
EVENTS_PATH = WEB_DIR / "train_events.jsonl"
EXPERIMENTS_DIR = WEB_DIR / "experiments"

_lock = threading.Lock()
_REPLACE_ATTEMPTS = 16


def new_job_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"train-{stamp}-{uuid.uuid4().hex[:8]}"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_replace_lock_error(exc: BaseException) -> bool:
    if isinstance(exc, PermissionError):
        return True
    if not isinstance(exc, OSError):
        return False
    winerror = getattr(exc, "winerror", None)
    if winerror in {5, 32}:  # ACCESS_DENIED, SHARING_VIOLATION
        return True
    return exc.errno in {13, 11, 16}


def _clear_writable(path: Path) -> None:
    try:
        if path.exists():
            path.chmod(stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass


def _replace_with_retry(tmp_path: Path, destination: Path) -> None:
    """Replace ``destination`` with ``tmp_path``, retrying Windows lock errors."""
    last_error: BaseException | None = None
    for attempt in range(_REPLACE_ATTEMPTS):
        try:
            _clear_writable(destination)
            os.replace(tmp_path, destination)
            return
        except OSError as exc:
            if not _is_replace_lock_error(exc):
                raise
            last_error = exc
            time.sleep(min(0.05 * (2 ** min(attempt, 5)), 0.75))
    # Last resort: copy bytes into the destination in place. Not atomic across
    # processes, but keeps training alive when Windows holds a share lock.
    try:
        text = tmp_path.read_text(encoding="utf-8")
        _clear_writable(destination)
        with destination.open("w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        return
    except OSError as fallback_exc:
        raise last_error or fallback_exc from fallback_exc


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    ensure_dirs()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        _replace_with_retry(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _append_jsonl(path: Path, row: dict[str, Any]) -> None:
    ensure_dirs()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def empty_progress(job_id: str, **extra: Any) -> dict[str, Any]:
    payload = {
        "job_id": job_id,
        "status": "idle",
        "phase": "idle",
        "mode": None,
        "device": None,
        "epoch": None,
        "total_epochs": None,
        "batch": None,
        "total_batches": None,
        "optimizer_step": 0,
        "total_optimizer_steps": None,
        "overall_progress": None,
        "epoch_progress": None,
        "train_loss": None,
        "validation_loss": None,
        "validation_accuracy": None,
        "validation_precision": None,
        "validation_recall": None,
        "validation_f1": None,
        "validation_macro_f1": None,
        "learning_rate": None,
        "best_validation_macro_f1": None,
        "elapsed_seconds": None,
        "estimated_remaining_seconds": None,
        "train_samples": None,
        "validation_samples": None,
        "batch_size": None,
        "max_sequence_length": None,
        "freeze_encoder": None,
        "updated_at": _now(),
        "message": None,
    }
    payload.update(extra)
    return payload


def write_progress(payload: dict[str, Any]) -> dict[str, Any]:
    data = dict(payload)
    data["updated_at"] = _now()
    with _lock:
        _atomic_write_json(PROGRESS_PATH, data)
    return data


def read_progress() -> dict[str, Any]:
    if not PROGRESS_PATH.is_file():
        return empty_progress("none")
    try:
        return json.loads(PROGRESS_PATH.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return empty_progress("none", status="idle", message="corrupt_progress")


def append_history(row: dict[str, Any]) -> None:
    payload = dict(row)
    payload.setdefault("recorded_at", _now())
    with _lock:
        _append_jsonl(HISTORY_PATH, payload)


def append_event(job_id: str, event: str, **details: Any) -> None:
    row = {"job_id": job_id, "event": event, "timestamp": _now(), **details}
    with _lock:
        _append_jsonl(EVENTS_PATH, row)


def clear_run_artifacts() -> None:
    """Reset history/events for a new job. Progress is rewritten by the caller."""
    ensure_dirs()
    WEB_DIR.mkdir(parents=True, exist_ok=True)
    HISTORY_PATH.write_text("", encoding="utf-8")
    EVENTS_PATH.write_text("", encoding="utf-8")


def read_history(limit: int | None = None) -> list[dict[str, Any]]:
    rows = _read_jsonl(HISTORY_PATH)
    if limit is not None and limit >= 0:
        return rows[-limit:]
    return rows


def read_events(offset: int = 0, limit: int = 200) -> dict[str, Any]:
    rows = _read_jsonl(EVENTS_PATH)
    chunk = rows[offset : offset + limit]
    return {"offset": offset, "next_offset": offset + len(chunk), "total": len(rows), "events": chunk}


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def compute_progress(
    *,
    optimizer_step: int,
    total_optimizer_steps: int | None,
    batch: int | None,
    total_batches: int | None,
) -> tuple[float | None, float | None]:
    overall = None
    epoch = None
    if total_optimizer_steps and total_optimizer_steps > 0:
        overall = round(100.0 * min(optimizer_step, total_optimizer_steps) / total_optimizer_steps, 4)
    if total_batches and total_batches > 0 and batch is not None:
        epoch = round(100.0 * min(batch, total_batches) / total_batches, 4)
    return overall, epoch


def estimate_remaining(elapsed_seconds: float | None, overall_progress: float | None) -> float | None:
    if elapsed_seconds is None or overall_progress is None or overall_progress <= 0:
        return None
    if overall_progress >= 100:
        return 0.0
    return round(elapsed_seconds * (100.0 - overall_progress) / overall_progress, 2)


def archive_experiment(job_id: str, summary: dict[str, Any]) -> Path:
    EXPERIMENTS_DIR.mkdir(parents=True, exist_ok=True)
    path = EXPERIMENTS_DIR / f"{job_id}.json"
    payload = {
        "job_id": job_id,
        "archived_at": _now(),
        "progress": read_progress(),
        "history": read_history(),
        "events": _read_jsonl(EVENTS_PATH),
        "summary": summary,
    }
    _atomic_write_json(path, payload)
    index_path = EXPERIMENTS_DIR / "index.jsonl"
    _append_jsonl(
        index_path,
        {
            "job_id": job_id,
            "archived_at": payload["archived_at"],
            "status": summary.get("status") or payload["progress"].get("status"),
            "best_validation_macro_f1": summary.get("best_validation_macro_f1"),
            "mode": payload["progress"].get("mode"),
            "device": payload["progress"].get("device"),
            "path": str(path.as_posix()),
        },
    )
    return path


def list_experiments(limit: int = 50) -> list[dict[str, Any]]:
    rows = _read_jsonl(EXPERIMENTS_DIR / "index.jsonl")
    return list(reversed(rows[-limit:]))


def load_experiment(job_id: str) -> dict[str, Any] | None:
    path = EXPERIMENTS_DIR / f"{job_id}.json"
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
