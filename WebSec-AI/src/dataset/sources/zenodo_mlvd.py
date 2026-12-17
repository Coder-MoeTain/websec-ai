"""Import the Zenodo multi-language vulnerability/patch function dataset.

Source: https://zenodo.org/records/13870382 (DOI 10.5281/zenodo.13870382)
License: MIT (Zenodo metadata). Version 2.0.

Published CSV columns (v2 files): index, vul_code, is_vulnerable,
programming_language, method_name, file_name, repo_url, repo_owner, committer,
committer_date, commit_msg, cwe_id, cwe_name, cwe_description, cwe_url, cve_id,
patch.

Each row yields a vulnerable function (vul_code) and its patching counterpart
(patch). Labels are partially_verified dataset metadata and are not marked
supervision_eligible for the main supervised train split. They feed the
real-world CVE-linked evaluation track and future manual review.
"""

from __future__ import annotations

import csv
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

# JavaScript rows can exceed the default 128 KiB CSV field limit.
csv.field_size_limit(min(sys.maxsize, 16 * 1024 * 1024))

from src.constants import CWE_NAMES, LANGUAGES, REMEDIATION
from src.dataset.records import make_record
from src.net import DownloadError, download_file
from src.paths import EXTERNAL_DIR, RAW_DIR

ZENODO_RECORD = "13870382"
ZENODO_DOI = "10.5281/zenodo.13870382"
ZENODO_VERSION = "2.0"
ZENODO_LICENSE = "MIT"
SOURCE_NAME = "zenodo-mlvd"
BASE_URL = f"https://zenodo.org/api/records/{ZENODO_RECORD}/files"

LANGUAGE_FILES = {
    "java": "data_Java.csv",
    "python": "data_Python.csv",
    "php": "data_PHP.csv",
    "javascript": "data_JavaScript.csv",
}


def download_language_csvs(
    languages: Iterable[str] = LANGUAGES,
    *,
    force: bool = False,
    max_bytes: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Download Zenodo CSVs for the requested languages into data/external/zenodo-mlvd."""
    root = EXTERNAL_DIR / "zenodo-mlvd"
    root.mkdir(parents=True, exist_ok=True)
    results: dict[str, Any] = {
        "name": SOURCE_NAME,
        "doi": ZENODO_DOI,
        "record": ZENODO_RECORD,
        "version": ZENODO_VERSION,
        "license": ZENODO_LICENSE,
        "files": {},
        "status": "ok",
        "errors": [],
    }
    for language in languages:
        language = language.lower()
        filename = LANGUAGE_FILES.get(language)
        if not filename:
            results["errors"].append({"language": language, "error": "unsupported language"})
            continue
        destination = root / filename
        limit = None if max_bytes is None else max_bytes.get(language)
        if destination.is_file() and destination.stat().st_size > 0 and not force:
            results["files"][language] = {
                "path": f"data/external/zenodo-mlvd/{filename}",
                "bytes": destination.stat().st_size,
                "status": "cached",
            }
            continue
        url = f"{BASE_URL}/{filename}/content"
        try:
            written = download_file(url, destination, timeout=600, max_bytes=limit)
            results["files"][language] = {
                "path": f"data/external/zenodo-mlvd/{filename}",
                "bytes": written,
                "status": "downloaded",
                "url": url,
            }
        except DownloadError as exc:
            results["status"] = "partial"
            results["errors"].append({"language": language, "url": url, "error": str(exc)})
            results["files"][language] = {"status": "failed", "error": str(exc), "url": url}
    if not results["files"] and results["errors"]:
        results["status"] = "failed"
    (root / "download_manifest.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    return results


def collect_zenodo_mlvd(
    root: Path | None = None,
    *,
    languages: Iterable[str] = LANGUAGES,
    only_taxonomy_cwes: bool = True,
    max_pairs_per_lang_cwe: int | None = 40,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Parse downloaded CSVs into WebSec raw records for the four target languages."""
    root = root or (EXTERNAL_DIR / "zenodo-mlvd")
    records: list[dict[str, Any]] = []
    summary: dict[str, Any] = {
        "name": SOURCE_NAME,
        "doi": ZENODO_DOI,
        "version": ZENODO_VERSION,
        "license": ZENODO_LICENSE,
        "collection_date": datetime.now(timezone.utc).date().isoformat(),
        "by_language": {},
        "skipped_non_taxonomy_cwe": 0,
        "skipped_missing_code": 0,
        "skipped_cap": 0,
        "parsed_rows": 0,
        "status": "ok",
    }
    for language in languages:
        language = language.lower()
        path = root / LANGUAGE_FILES[language]
        if not path.is_file():
            summary["by_language"][language] = {"status": "missing_file", "path": str(path)}
            summary["status"] = "partial"
            continue
        lang_records, lang_stats = _parse_language_csv(
            path,
            language=language,
            only_taxonomy_cwes=only_taxonomy_cwes,
            max_pairs_per_lang_cwe=max_pairs_per_lang_cwe,
        )
        records.extend(lang_records)
        summary["by_language"][language] = lang_stats
        summary["parsed_rows"] += lang_stats.get("parsed_rows", 0)
        for key in ("skipped_non_taxonomy_cwe", "skipped_missing_code", "skipped_cap"):
            summary[key] += lang_stats.get(key, 0)

    out = RAW_DIR / SOURCE_NAME / "samples.jsonl"
    out.parent.mkdir(parents=True, exist_ok=True)
    from src.io_utils import write_jsonl

    write_jsonl(out, records)
    summary["records"] = len(records)
    summary["path"] = f"data/raw/{SOURCE_NAME}/samples.jsonl"
    (RAW_DIR / SOURCE_NAME / "collect_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    return records, summary


def _parse_language_csv(
    path: Path,
    *,
    language: str,
    only_taxonomy_cwes: bool,
    max_pairs_per_lang_cwe: int | None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    records: list[dict[str, Any]] = []
    parsed_rows = 0
    skipped_missing_code = 0
    skipped_non_taxonomy = 0
    skipped_cap = 0
    pair_counts: Counter[str] = Counter()

    with path.open(encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            parsed_rows += 1
            vul_code = (row.get("vul_code") or row.get("code") or "").strip()
            patch_code = (row.get("patch") or "").strip()
            if not vul_code or not patch_code:
                skipped_missing_code += 1
                continue
            cwe_id = _normalize_cwe(row.get("cwe_id"))
            if only_taxonomy_cwes and cwe_id not in CWE_NAMES:
                skipped_non_taxonomy += 1
                continue
            if cwe_id not in CWE_NAMES:
                continue
            if max_pairs_per_lang_cwe is not None and pair_counts[cwe_id] >= max_pairs_per_lang_cwe:
                skipped_cap += 1
                continue
            pair_counts[cwe_id] += 1
            records.extend(_pair_from_row(language, row, vul_code, patch_code, cwe_id))

    stats = {
        "status": "ok",
        "path": f"data/external/zenodo-mlvd/{path.name}",
        "parsed_rows": parsed_rows,
        "emitted_records": len(records),
        "pairs_kept": sum(pair_counts.values()),
        "by_cwe_pairs": dict(pair_counts),
        "skipped_non_taxonomy_cwe": skipped_non_taxonomy,
        "skipped_missing_code": skipped_missing_code,
        "skipped_cap": skipped_cap,
    }
    return records, stats


def _pair_from_row(
    language: str,
    row: dict[str, Any],
    vul_code: str,
    patch_code: str,
    cwe_id: str,
) -> list[dict[str, Any]]:
    index = str(row.get("index") or "").strip() or "unknown"
    pair_id = f"zenodo-mlvd:{language}:{index}"
    project = _project_id(row.get("repo_url"), row.get("repo_owner"))
    cve = (row.get("cve_id") or "").strip() or None
    base_prov = {
        "license": ZENODO_LICENSE,
        "real_world": True,
        "source_dataset_version": ZENODO_VERSION,
        "zenodo_doi": ZENODO_DOI,
        "zenodo_record": ZENODO_RECORD,
        "zenodo_index": index,
        "repository_url": row.get("repo_url"),
        "function_name": row.get("method_name"),
        "file_path": row.get("file_name"),
        "cve_id": cve,
        "original_cwe_id": cwe_id,
        "original_cwe_name": row.get("cwe_name"),
        "commit_message": row.get("commit_msg"),
        "committer": row.get("committer"),
        "committer_date": row.get("committer_date"),
        "collection_date": datetime.now(timezone.utc).date().isoformat(),
        "label_scope": "function",
    }
    vul_expl = (
        f"Zenodo MLVD v{ZENODO_VERSION} ({ZENODO_DOI}) marks function index {index} as vulnerable "
        f"with {cwe_id}"
        + (f" / {cve}" if cve else "")
        + ". Label comes from the published dataset metadata; the function was not independently re-audited here."
    )
    patch_expl = (
        f"Zenodo MLVD v{ZENODO_VERSION} ({ZENODO_DOI}) marks the patch column of index {index} as the "
        "patching counterpart. The patch is not assumed to prove the entire file is secure."
    )
    out: list[dict[str, Any]] = []
    for role, code, label, explanation in (
        ("vulnerable", vul_code, 1, vul_expl),
        ("patch", patch_code, 0, patch_expl),
    ):
        prov = dict(base_prov)
        prov["pair_role"] = role
        out.append(
            make_record(
                sample_id=f"zenodo-mlvd-{language}-{index}-{role}",
                language=language,
                cwe_id=cwe_id,
                label=label,
                source_code=code,
                explanation=explanation,
                remediation=REMEDIATION[cwe_id],
                provenance_source=SOURCE_NAME,
                source_reference=row.get("repo_url") or f"https://doi.org/{ZENODO_DOI}",
                validation_status="partially_verified",
                validation_method="zenodo_mlvd_metadata_vul_patch_pair",
                project_id=project,
                group_id=pair_id,
                pair_id=pair_id,
                supervision_eligible=False,
                extra_provenance=prov,
                extra_validation={
                    "verification_status": "partially_verified",
                    "note": (
                        "Retained for real-world CVE-linked evaluation and future manual review; "
                        "not main-train supervised."
                    ),
                },
            )
        )
    return out


def _project_id(repo_url: str | None, repo_owner: str | None) -> str:
    if repo_url:
        cleaned = str(repo_url).rstrip("/").removesuffix(".git")
        if "github.com/" in cleaned:
            return "github:" + cleaned.split("github.com/", 1)[1]
        return f"repo:{cleaned}"
    if repo_owner:
        return f"owner:{repo_owner}"
    return "zenodo-mlvd:unknown-project"


def _normalize_cwe(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in {"none", "null", "nan"}:
        return None
    if text.isdigit():
        return f"CWE-{int(text)}"
    if text.upper().startswith("CWE-"):
        return "CWE-" + text.split("-", 1)[1]
    return text
