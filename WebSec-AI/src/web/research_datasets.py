"""Read-only browser for research datasets under ``datasets/``."""

from __future__ import annotations

import csv
import gzip
import json
import zipfile
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query

from src.paths import DATASETS_DIR, DATASETS_META_DIR, DATASETS_RAW_DIR, ROOT
from src.web.auth import Principal, require_capability

router = APIRouter(prefix="/research-datasets", tags=["research-datasets"])
Read = Annotated[Principal, Depends(require_capability("read"))]

FOLDER_BY_ID = {
    "MITRE_ATT&CK": "mitre_attack",
    "NVD_CVE": "nvd_cve",
    "NIST_SARD": "nist_sard",
    "OWASP_Benchmark": "owasp_benchmark",
    "UNSW_NB15": "unsw_nb15",
    "Cybench": "cybench",
}

SKIP_DIR_NAMES = {".git", "__pycache__", ".venv", "node_modules", ".github"}
TEXT_SUFFIXES = {
    ".txt", ".md", ".csv", ".tsv", ".json", ".jsonl", ".yaml", ".yml", ".xml",
    ".py", ".java", ".js", ".ts", ".php", ".c", ".cpp", ".h", ".html", ".css",
    ".sh", ".bat", ".ps1", ".properties", ".ini", ".cfg", ".log", ".meta",
}
PREVIEW_MAX_BYTES = 256_000
LIST_LIMIT_DEFAULT = 200
LIST_LIMIT_MAX = 500
CSV_ROW_LIMIT = 50
JSON_ITEM_LIMIT = 25


def _registry_path() -> Path:
    return DATASETS_META_DIR / "dataset_registry.csv"


def _read_registry() -> list[dict[str, str]]:
    path = _registry_path()
    if not path.is_file():
        return []
    with path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _raw_roots() -> list[Path]:
    roots = [DATASETS_RAW_DIR]
    alt = ROOT.parent / "WebSec-AI-Research" / "datasets" / "raw"
    if alt.is_dir() and alt.resolve() not in {path.resolve() for path in roots if path.exists()}:
        roots.append(alt)
    return roots


def _folder_for(dataset_id: str) -> Path:
    folder = FOLDER_BY_ID.get(dataset_id)
    if not folder:
        raise HTTPException(status_code=404, detail={"error": "not_found", "message": "Unknown dataset."})
    for root in _raw_roots():
        candidate = root / folder
        if candidate.exists():
            return candidate
    return DATASETS_RAW_DIR / folder


def _safe_join(base: Path, rel: str) -> Path:
    rel = (rel or "").replace("\\", "/").lstrip("/")
    if ".." in Path(rel).parts:
        raise HTTPException(status_code=400, detail={"error": "bad_path", "message": "Invalid path."})
    target = (base / rel).resolve()
    base_resolved = base.resolve()
    if target != base_resolved and base_resolved not in target.parents:
        raise HTTPException(status_code=400, detail={"error": "bad_path", "message": "Path escapes dataset root."})
    return target


def _count_files(root: Path, limit: int = 8_000) -> tuple[int, int]:
    import os

    if not root.exists():
        return 0, 0
    files = 0
    total = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in SKIP_DIR_NAMES]
        for name in filenames:
            files += 1
            try:
                total += (Path(dirpath) / name).stat().st_size
            except OSError:
                pass
            if files >= limit:
                return files, total
    return files, total


def _human_bytes(num: int) -> str:
    value = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{num} B"


def _shallow_stats(root: Path) -> tuple[int, int]:
    """Fast card stats: files at top level + immediate child file sizes only."""
    files = 0
    total = 0
    try:
        for child in root.iterdir():
            if child.name in SKIP_DIR_NAMES:
                continue
            try:
                if child.is_file():
                    files += 1
                    total += child.stat().st_size
                elif child.is_dir():
                    files += 1
                    for nested in child.iterdir():
                        if nested.name in SKIP_DIR_NAMES:
                            continue
                        if nested.is_file():
                            try:
                                total += nested.stat().st_size
                            except OSError:
                                pass
            except OSError:
                continue
    except OSError:
        return 0, 0
    return files, total


def _dataset_card(row: dict[str, str], *, deep: bool = False) -> dict[str, Any]:
    dataset_id = row.get("dataset_name") or ""
    folder = _folder_for(dataset_id) if dataset_id in FOLDER_BY_ID else None
    present = bool(folder and folder.exists())
    if present:
        files, bytes_total = _count_files(folder) if deep else _shallow_stats(folder)
    else:
        files, bytes_total = 0, 0
    status = row.get("status") or "Pending"
    if present and status == "Pending":
        status = "Acquired"
    elif not present and status == "Acquired":
        status = "Missing"
    display_path = None
    if folder and present:
        try:
            display_path = folder.relative_to(ROOT).as_posix()
        except ValueError:
            display_path = str(folder).replace("\\", "/")
    return {
        "id": dataset_id,
        "source_url": row.get("source_url"),
        "domain": row.get("domain"),
        "format": row.get("format"),
        "license": row.get("license"),
        "version": row.get("version"),
        "purpose": row.get("purpose"),
        "status": status,
        "present": present,
        "path": display_path,
        "file_count": files,
        "bytes": bytes_total,
        "size_label": _human_bytes(bytes_total) if present else "—",
        "stats_mode": "deep" if deep else "shallow",
    }


@router.get("/validation-profile")
def get_validation_profile(_principal: Read) -> dict[str, Any]:
    path = DATASETS_DIR / "reports" / "dataset_validation_profile.json"
    if not path.is_file():
        raise HTTPException(
            status_code=404,
            detail={"error": "not_found", "message": "Run dataset validation profiling first."},
        )
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=500,
            detail={"error": "unreadable", "message": "Validation report is unreadable."},
        ) from exc


@router.post("/validation-profile/run")
def run_validation_profile(_principal: Read) -> dict[str, Any]:
    from src.dataset.research_profile import profile_all, write_reports

    report = profile_all(update_registry=True)
    paths = write_reports(report)
    return {"ok": True, "summary": report["summary"], "outputs": paths, "report": report}


@router.get("/full-audit")
def get_full_audit(_principal: Read) -> dict[str, Any]:
    path = DATASETS_DIR / "reports" / "dataset_full_audit.json"
    if not path.is_file():
        raise HTTPException(
            status_code=404,
            detail={"error": "not_found", "message": "Run the full dataset audit first."},
        )
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=500,
            detail={"error": "unreadable", "message": "Full audit report is unreadable."},
        ) from exc


@router.post("/full-audit/run")
def run_full_audit_api(_principal: Read) -> dict[str, Any]:
    from src.dataset.research_audit import run_full_audit

    report = run_full_audit()
    return {"ok": True, "overall": report.get("overall"), "outputs": report.get("outputs"), "report": report}


@router.get("")
def list_research_datasets(_principal: Read) -> dict[str, Any]:
    rows = _read_registry()
    datasets = [_dataset_card(row, deep=False) for row in rows if row.get("dataset_name") in FOLDER_BY_ID]
    return {
        "root": str(DATASETS_DIR.relative_to(ROOT)).replace("\\", "/"),
        "registry": str(_registry_path().relative_to(ROOT)).replace("\\", "/") if _registry_path().is_file() else None,
        "datasets": datasets,
        "totals": {
            "count": len(datasets),
            "present": sum(1 for item in datasets if item["present"]),
            "bytes": sum(item["bytes"] for item in datasets),
        },
    }


@router.get("/{dataset_id}")
def get_research_dataset(dataset_id: str, _principal: Read) -> dict[str, Any]:
    rows = {row.get("dataset_name"): row for row in _read_registry()}
    row = rows.get(dataset_id)
    if not row:
        raise HTTPException(status_code=404, detail={"error": "not_found", "message": "Dataset not in registry."})
    card = _dataset_card(row, deep=True)
    folder = _folder_for(dataset_id)
    top_level = []
    if folder.exists():
        for child in sorted(folder.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            if child.name in SKIP_DIR_NAMES:
                continue
            try:
                stat = child.stat()
            except OSError:
                continue
            top_level.append({
                "name": child.name,
                "path": child.name,
                "type": "dir" if child.is_dir() else "file",
                "bytes": 0 if child.is_dir() else stat.st_size,
                "size_label": "—" if child.is_dir() else _human_bytes(stat.st_size),
            })
    notes = []
    for name in ("SELECTION.md", "SOURCE.md", "ACQUISITION.md", "README.md"):
        note_path = folder / name
        if note_path.is_file():
            try:
                notes.append({"name": name, "text": note_path.read_text(encoding="utf-8", errors="replace")[:4000]})
            except OSError:
                pass
    return {**card, "entries": top_level, "notes": notes}


@router.get("/{dataset_id}/files")
def list_research_dataset_files(
    dataset_id: str,
    _principal: Read,
    path: str = Query(default=""),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=LIST_LIMIT_DEFAULT, ge=1, le=LIST_LIMIT_MAX),
) -> dict[str, Any]:
    folder = _folder_for(dataset_id)
    if not folder.exists():
        raise HTTPException(status_code=404, detail={"error": "not_found", "message": "Dataset folder missing."})
    target = _safe_join(folder, path)
    if not target.exists():
        raise HTTPException(status_code=404, detail={"error": "not_found", "message": "Path not found."})
    if not target.is_dir():
        raise HTTPException(status_code=400, detail={"error": "not_directory", "message": "Path is not a directory."})

    children = []
    for child in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
        if child.name in SKIP_DIR_NAMES:
            continue
        try:
            stat = child.stat()
        except OSError:
            continue
        rel = child.relative_to(folder).as_posix()
        children.append({
            "name": child.name,
            "path": rel,
            "type": "dir" if child.is_dir() else "file",
            "bytes": 0 if child.is_dir() else stat.st_size,
            "size_label": "—" if child.is_dir() else _human_bytes(stat.st_size),
            "suffix": "" if child.is_dir() else child.suffix.lower(),
        })
    page = children[offset: offset + limit]
    crumbs = []
    if path:
        parts = Path(path.replace("\\", "/")).parts
        acc = []
        for part in parts:
            acc.append(part)
            crumbs.append({"name": part, "path": "/".join(acc)})
    return {
        "dataset_id": dataset_id,
        "path": path.replace("\\", "/").strip("/"),
        "crumbs": crumbs,
        "offset": offset,
        "limit": limit,
        "total": len(children),
        "entries": page,
    }


def _preview_csv(raw: bytes) -> dict[str, Any]:
    text = raw.decode("utf-8", errors="replace")
    reader = csv.reader(text.splitlines())
    rows = list(reader)
    if not rows:
        return {"kind": "csv", "headers": [], "rows": [], "truncated": False}
    headers = rows[0]
    body = rows[1: CSV_ROW_LIMIT + 1]
    return {
        "kind": "csv",
        "headers": headers,
        "rows": body,
        "row_count_preview": len(body),
        "truncated": len(rows) - 1 > CSV_ROW_LIMIT,
    }


def _preview_json(raw: bytes) -> dict[str, Any]:
    data = json.loads(raw.decode("utf-8", errors="replace"))
    if isinstance(data, list):
        sample = data[:JSON_ITEM_LIMIT]
        return {
            "kind": "json",
            "structure": "array",
            "length": len(data),
            "sample": sample,
            "truncated": len(data) > JSON_ITEM_LIMIT,
        }
    if isinstance(data, dict):
        # NVD-style payloads
        for key in ("vulnerabilities", "CVE_Items", "objects"):
            value = data.get(key)
            if isinstance(value, list):
                return {
                    "kind": "json",
                    "structure": "object",
                    "keys": sorted(data.keys())[:40],
                    "focus": key,
                    "length": len(value),
                    "sample": value[:JSON_ITEM_LIMIT],
                    "truncated": len(value) > JSON_ITEM_LIMIT,
                }
        return {
            "kind": "json",
            "structure": "object",
            "keys": sorted(data.keys())[:40],
            "sample": {k: data[k] for k in list(data)[:12]},
            "truncated": len(data) > 12,
        }
    return {"kind": "json", "structure": type(data).__name__, "sample": data, "truncated": False}


def _preview_zip(path: Path) -> dict[str, Any]:
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
    return {
        "kind": "zip",
        "entries": len(names),
        "sample": names[:LIST_LIMIT_DEFAULT],
        "truncated": len(names) > LIST_LIMIT_DEFAULT,
    }


@router.get("/{dataset_id}/preview")
def preview_research_dataset_file(
    dataset_id: str,
    _principal: Read,
    path: str = Query(..., min_length=1),
) -> dict[str, Any]:
    folder = _folder_for(dataset_id)
    if not folder.exists():
        raise HTTPException(status_code=404, detail={"error": "not_found", "message": "Dataset folder missing."})
    target = _safe_join(folder, path)
    if not target.exists() or not target.is_file():
        raise HTTPException(status_code=404, detail={"error": "not_found", "message": "File not found."})
    try:
        size = target.stat().st_size
    except OSError as exc:
        raise HTTPException(status_code=400, detail={"error": "unreadable", "message": "Unable to read file."}) from exc

    suffix = target.suffix.lower()
    meta = {
        "dataset_id": dataset_id,
        "path": target.relative_to(folder).as_posix(),
        "name": target.name,
        "bytes": size,
        "size_label": _human_bytes(size),
        "suffix": suffix,
    }

    try:
        if suffix == ".zip":
            return {**meta, "preview": _preview_zip(target)}
        if suffix == ".gz" and target.name.endswith(".json.gz"):
            with gzip.open(target, "rb") as handle:
                raw = handle.read(PREVIEW_MAX_BYTES + 1)
            truncated = len(raw) > PREVIEW_MAX_BYTES
            raw = raw[:PREVIEW_MAX_BYTES]
            # Incomplete JSON is common when truncated; fall back to text head.
            try:
                preview = _preview_json(raw)
                preview["bytes_read"] = len(raw)
                preview["truncated"] = truncated or preview.get("truncated", False)
                return {**meta, "preview": preview}
            except json.JSONDecodeError:
                text = raw.decode("utf-8", errors="replace")
                return {
                    **meta,
                    "preview": {
                        "kind": "text",
                        "text": text[:80_000],
                        "truncated": truncated or len(text) > 80_000,
                        "note": "Showing the start of a large gzip JSON feed.",
                    },
                }
        if suffix in TEXT_SUFFIXES or suffix == "":
            raw = target.read_bytes()[: PREVIEW_MAX_BYTES + 1]
            truncated = len(raw) > PREVIEW_MAX_BYTES
            raw = raw[:PREVIEW_MAX_BYTES]
            if suffix == ".csv" or suffix == ".tsv":
                preview = _preview_csv(raw)
                preview["truncated"] = truncated or preview.get("truncated", False)
                return {**meta, "preview": preview}
            if suffix == ".json" or suffix == ".jsonl":
                if suffix == ".jsonl":
                    lines = raw.decode("utf-8", errors="replace").splitlines()
                    sample = []
                    for line in lines[:JSON_ITEM_LIMIT]:
                        try:
                            sample.append(json.loads(line))
                        except json.JSONDecodeError:
                            sample.append(line)
                    return {
                        **meta,
                        "preview": {
                            "kind": "jsonl",
                            "sample": sample,
                            "truncated": truncated or len(lines) > JSON_ITEM_LIMIT,
                        },
                    }
                try:
                    preview = _preview_json(raw)
                    preview["truncated"] = truncated or preview.get("truncated", False)
                    return {**meta, "preview": preview}
                except json.JSONDecodeError:
                    pass
            text = raw.decode("utf-8", errors="replace")
            return {
                **meta,
                "preview": {"kind": "text", "text": text[:80_000], "truncated": truncated or len(text) > 80_000},
            }
    except OSError as exc:
        raise HTTPException(status_code=400, detail={"error": "unreadable", "message": "Unable to preview file."}) from exc

    return {
        **meta,
        "preview": {
            "kind": "binary",
            "note": "Binary or unsupported type. Open the path on disk to inspect fully.",
        },
    }
