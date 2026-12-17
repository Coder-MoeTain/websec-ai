"""Shared utilities for WebSec-AI research dataset pipeline."""

from __future__ import annotations

import csv
import hashlib
import json
import logging
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATASETS = PROJECT_ROOT / "datasets"
RAW = DATASETS / "raw"
PROCESSED = DATASETS / "processed"
NORMALIZED = DATASETS / "normalized"
REPORTS = DATASETS / "reports"
METADATA = DATASETS / "metadata"
TRAINING = DATASETS / "training"
VALIDATION = DATASETS / "validation"
TESTING = DATASETS / "testing"
RESEARCH = PROJECT_ROOT / "research"
CONFIGS = RESEARCH / "configs"
DOCS = RESEARCH / "documentation"

SCHEMA_VERSION = "1.0.0"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
CWE_RE = re.compile(r"^CWE-\d+$", re.I)
ATTACK_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

SYSTEM_PROMPT = (
    "You are an evidence-grounded cybersecurity assessment assistant. "
    "Use only authorized security workflows. Distinguish verified evidence "
    "from uncertainty. Do not invent CVE, CWE, or ATT&CK relationships."
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def setup_logging(name: str = "websec.pipeline") -> logging.Logger:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        force=False,
    )
    return logging.getLogger(name)


def ensure_parent(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def write_json(path: Path, obj: Any) -> Path:
    ensure_parent(path)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def write_jsonl(path: Path, records: Iterable[dict[str, Any]]) -> int:
    ensure_parent(path)
    n = 0
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
            n += 1
    return n


def iter_jsonl(path: Path) -> Iterator[tuple[int, dict[str, Any] | None, str | None]]:
    with path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                yield line_no, json.loads(line), None
            except Exception as exc:  # noqa: BLE001
                yield line_no, None, str(exc)


def count_jsonl(path: Path) -> int:
    if not path.is_file():
        return 0
    n = 0
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                n += 1
    return n


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        return str(path)


def content_files(root: Path) -> list[Path]:
    """List content files excluding .git internals."""
    out: list[Path] = []
    if not root.exists():
        return out
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        parts = set(path.parts)
        if ".git" in parts:
            continue
        out.append(path)
    return out


def dir_stats(root: Path) -> dict[str, Any]:
    files = content_files(root)
    by_ext: dict[str, int] = {}
    total = 0
    for path in files:
        ext = path.suffix.lower() or "(none)"
        by_ext[ext] = by_ext.get(ext, 0) + 1
        try:
            total += path.stat().st_size
        except OSError:
            pass
    return {
        "path": rel(root) if root.exists() else None,
        "exists": root.exists(),
        "file_count": len(files),
        "size_bytes": total,
        "size_mb": round(total / (1024 * 1024), 2),
        "extensions": dict(sorted(by_ext.items(), key=lambda x: (-x[1], x[0]))),
    }


def git_info(root: Path) -> dict[str, Any]:
    info: dict[str, Any] = {"is_git": False}
    git_dir = root / ".git"
    if not git_dir.exists():
        return info
    info["is_git"] = True
    try:
        import subprocess

        def run(args: list[str]) -> str:
            r = subprocess.run(
                ["git", "-C", str(root), *args],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            return (r.stdout or "").strip()

        info["commit"] = run(["rev-parse", "HEAD"]) or None
        info["short_commit"] = run(["rev-parse", "--short", "HEAD"]) or None
        info["branch"] = run(["rev-parse", "--abbrev-ref", "HEAD"]) or None
        info["shallow"] = run(["rev-parse", "--is-shallow-repository"]) == "true"
        remote = run(["remote", "get-url", "origin"])
        info["remote"] = remote or None
    except Exception as exc:  # noqa: BLE001
        info["error"] = str(exc)
    return info


def write_md_table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(str(c) for c in row) + " |")
    return "\n".join(lines)


def base_record(
    *,
    record_id: str,
    dataset: str,
    source_record_id: str,
    task_type: str,
    domain: list[str] | str,
    input_obj: dict[str, Any],
    finding: dict[str, Any] | None = None,
    evidence: list[dict[str, Any]] | None = None,
    labels: dict[str, Any] | None = None,
    provenance: dict[str, Any],
    split: str = "unassigned",
    source_extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    source = {
        "dataset": dataset,
        "source_record_id": source_record_id,
        "source_version": provenance.get("source_version"),
    }
    if source_extra:
        source.update(source_extra)
    return {
        "record_id": record_id,
        "schema_version": SCHEMA_VERSION,
        "source": source,
        "domain": domain if isinstance(domain, list) else [domain],
        "task_type": task_type,
        "input": input_obj,
        "evidence": evidence or [],
        "finding": finding or {},
        "recommendation": [],
        "labels": labels or {},
        "provenance": provenance,
        "split": split,
        "safety": {"authorized_lab_only": True, "execution_performed": False},
        "annotation": {
            "method": provenance.get("annotation_method", "source_extracted"),
            "confidence": None,
            "review_status": provenance.get("review_status", "unreviewed"),
        },
    }


def add_project_to_syspath() -> None:
    root = str(PROJECT_ROOT)
    if root not in sys.path:
        sys.path.insert(0, root)


def read_csv_dicts(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        # OWASP expectedresults has a comment first line
        sample = handle.readline()
        if sample.startswith("#"):
            pass
        else:
            handle.seek(0)
        reader = csv.DictReader(handle)
        return [dict(row) for row in reader]
