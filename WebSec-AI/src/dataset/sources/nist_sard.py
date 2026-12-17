"""NIST SARD collectors.

Juliet Java 1.3 is a public-domain synthetic test suite. A file usually contains
both a vulnerable method and one or more repaired methods, so the file as a
whole is not given one binary label. Methods are extracted separately.

The SARD search API is used for additional test cases. Mixed or unlabeled cases
are not forced into the binary label.
"""

from __future__ import annotations

import io
import json
import re
import zipfile
from pathlib import Path
from typing import Any

from src.constants import CWE_NAMES, REMEDIATION
from src.dataset.records import make_record
from src.net import DownloadError, download_file, fetch_bytes

JULIET_PROJECT = "nist-juliet-java-1.3"
# Parameter list must use [^)]*, not [^;]*: the latter can latch onto ')' inside
# later conditions such as if (true) and then treat that block's '{' as the method open.
METHOD_RE = re.compile(
    r"(?m)^[ \t]*(?:public|protected|private)\s+(?:static\s+)?[\w<>\[\]]+\s+"
    r"(bad|good[A-Za-z0-9_]*)\s*\([^)]*\)\s*(?:throws\s+[^{]+)?\{"
)
CWE_DIR_RE = re.compile(r"CWE(\d+)_")
# Direct CWE parent relationships used only so Juliet's more specific identifiers
# can enter the v1 taxonomy. The original identifier is kept on the record.
JULIET_PARENT = {
    "CWE-23": "CWE-22",
    "CWE-36": "CWE-22",
    "CWE-80": "CWE-79",
    "CWE-81": "CWE-79",
    "CWE-83": "CWE-79",
    "CWE-259": "CWE-798",
    "CWE-321": "CWE-798",
}


def collect_juliet_zip(zip_path: Path, max_files_per_cwe: int) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if not zip_path.is_file():
        raise FileNotFoundError(f"Juliet archive not found: {zip_path}")
    records: list[dict[str, Any]] = []
    per_cwe_files: dict[str, int] = {}
    skipped = {"no_marked_method": 0, "cap": 0, "outside_taxonomy": 0}
    seen_files: dict[str, int] = {}
    with zipfile.ZipFile(zip_path) as archive:
        names = sorted(name for name in archive.namelist() if name.endswith(".java") and "CWE" in name)
        # Baseline Juliet files end in _01.java and are less flow-variant heavy.
        names.sort(key=lambda name: (0 if name.endswith("_01.java") else 1, name))
        for name in names:
            match = CWE_DIR_RE.search(name)
            if not match:
                continue
            original_cwe = f"CWE-{int(match.group(1))}"
            cwe_id = taxonomy_cwe(original_cwe)
            if cwe_id is None:
                skipped["outside_taxonomy"] += 1
                continue
            if seen_files.get(original_cwe, 0) >= max_files_per_cwe:
                skipped["cap"] += 1
                continue
            source = archive.read(name).decode("utf-8", errors="replace")
            extracted = extract_juliet_methods(source)
            if not extracted:
                skipped["no_marked_method"] += 1
                continue
            seen_files[original_cwe] = seen_files.get(original_cwe, 0) + 1
            per_cwe_files[original_cwe] = per_cwe_files.get(original_cwe, 0) + 1
            family = _family_id(name)
            mapping_note = ""
            if original_cwe != cwe_id:
                mapping_note = f" Juliet identifies this file as {original_cwe}, a child of {cwe_id}. The original identifier is retained."
            for method_name, method_source, label in extracted:
                records.append(
                    make_record(
                        sample_id=f"juliet-{Path(name).stem}-{method_name}",
                        language="java",
                        cwe_id=cwe_id,
                        label=label,
                        source_code=method_source,
                        explanation=(
                            "NIST Juliet Java 1.3 synthetic test case. "
                            f"Method {method_name} is labeled from the Juliet naming and comment convention "
                            f"({'POTENTIAL FLAW' if label == 1 else 'FIX'}), not from an exploit attempt. "
                            "Juliet cases are synthetic, highly regular, and a poor sole basis for estimating real-world performance."
                            + mapping_note
                        ),
                        remediation=REMEDIATION[cwe_id],
                        provenance_source="nist-sard-juliet",
                        source_reference=name,
                        validation_status="sard_metadata",
                        validation_method="juliet_method_comment",
                        project_id=JULIET_PROJECT,
                        group_id=JULIET_PROJECT,
                        supervision_eligible=True,
                        extra_provenance={
                            "license": "Public domain in the United States; CC0 1.0 for foreign rights claimed by NIST.",
                            "suite": "Juliet Java 1.3",
                            "test_suite_id": 111,
                            "family_id": family,
                            "file": name,
                            "method": method_name,
                            "original_cwe_id": original_cwe,
                            "synthetic_test_suite": True,
                            "real_world": False,
                        },
                    )
                )
    summary = {
        "records": len(records),
        "files_used_per_cwe": {key: value for key, value in per_cwe_files.items() if value},
        "skipped": skipped,
        "max_files_per_cwe": max_files_per_cwe,
    }
    return records, summary


def taxonomy_cwe(original_cwe: str) -> str | None:
    mapped = JULIET_PARENT.get(original_cwe, original_cwe)
    if mapped in CWE_NAMES:
        return mapped
    return None


def extract_juliet_methods(source: str) -> list[tuple[str, str, int]]:
    """Return (method name, self-contained source, label) for unambiguous methods.

    Vulnerable samples are ``bad*`` methods that contain a POTENTIAL FLAW comment
    and no FIX comment. Secure samples are ``good*`` methods that contain a FIX
    comment and no POTENTIAL FLAW comment. ``goodG2B`` methods keep a bad sink
    with a safe source; they are skipped because a binary label would be ambiguous.
    """
    header = _java_header(source)
    found: list[tuple[str, str, int]] = []
    for match in METHOD_RE.finditer(source):
        name = match.group(1)
        body, _end = _brace_block(source, match.end() - 1)
        if body is None:
            continue
        method = source[match.start() : _end]
        flaw = "POTENTIAL FLAW" in method
        fix = "FIX:" in method
        if name.startswith("bad") and flaw and not fix:
            label = 1
        elif name.startswith("good") and fix and not flaw:
            label = 0
        else:
            continue
        wrapped = header + method + "\n}\n"
        found.append((name, wrapped, label))
    return found


def _java_header(source: str) -> str:
    class_match = re.search(r"(?m)^(?:public\s+)?(?:abstract\s+|final\s+)?class\s+\w+[^{]*\{", source)
    if not class_match:
        return "class ExtractedJulietCase {\n"
    return source[: class_match.end()] + "\n"


def _brace_block(source: str, open_index: int) -> tuple[str | None, int]:
    """Return the brace-delimited block starting at ``open_index``.

    Braces inside line/block comments and string/char literals are ignored so
    method bodies with quoted ``{`` / ``}`` still extract correctly.
    """
    depth = 0
    index = open_index
    length = len(source)
    while index < length:
        char = source[index]
        nxt = source[index + 1] if index + 1 < length else ""
        if char == "/" and nxt == "/":
            index = source.find("\n", index)
            if index < 0:
                break
            continue
        if char == "/" and nxt == "*":
            end = source.find("*/", index + 2)
            if end < 0:
                break
            index = end + 2
            continue
        if char in {'"', "'"}:
            quote = char
            index += 1
            while index < length:
                cur = source[index]
                if cur == "\\" and index + 1 < length:
                    index += 2
                    continue
                if cur == quote:
                    index += 1
                    break
                index += 1
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return source[open_index : index + 1], index + 1
        index += 1
    return None, open_index


def _family_id(name: str) -> str:
    stem = Path(name).stem
    stem = re.sub(r"_\d+$", "", stem)
    return f"juliet:{stem}"


def search_sard_cases(
    api_url: str,
    cwe_id: str,
    language: str,
    state: str,
    page: int,
    limit: int,
) -> dict[str, Any]:
    query = (
        f"{api_url}?flaw%5B%5D={cwe_id}&language%5B%5D={language}"
        f"&state%5B%5D={state}&page={page}&limit={limit}"
    )
    payload = json.loads(fetch_bytes(query, timeout=60).decode("utf-8"))
    if not isinstance(payload, dict) or "testCases" not in payload:
        raise DownloadError(f"Unexpected SARD response for {cwe_id} {language} {state}")
    return payload


def collect_sard_api(
    config: dict[str, Any],
    destination: Path,
    only_cwes: list[str] | None = None,
    only_languages: tuple[str, ...] | None = None,
    skip_identifiers: set[str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Download small, individually labeled SARD test cases.

    Large application archives are skipped. Cases whose state is not ``good``
    or ``bad`` are not given a binary label.
    """
    api_url = config["api_url"]
    max_cases = int(config.get("api_max_cases_per_query", 3))
    max_pages = int(config.get("api_max_pages", 2))
    max_zip = int(config.get("api_max_zip_bytes", 1_500_000))
    languages = only_languages or ("java", "php", "python", "javascript")
    cwe_ids = only_cwes or list(CWE_NAMES)
    records: list[dict[str, Any]] = []
    errors: list[str] = []
    skipped_large = 0
    downloaded = 0
    seen_ids: set[str] = set(skip_identifiers or ())

    for cwe_id in cwe_ids:
        for language in languages:
            for state in ("bad", "good"):
                kept = 0
                for page in range(1, max_pages + 1):
                    if kept >= max_cases:
                        break
                    try:
                        payload = search_sard_cases(api_url, cwe_id, language, state, page, 20)
                    except (DownloadError, json.JSONDecodeError, TimeoutError, OSError) as exc:
                        errors.append(f"{cwe_id} {language} {state} page {page}: {exc}")
                        break
                    cases = payload.get("testCases") or []
                    if not cases:
                        break
                    for case in cases:
                        if kept >= max_cases:
                            break
                        identifier = str(case.get("identifier") or "")
                        if not identifier or identifier in seen_ids:
                            continue
                        properties = _run_properties(case)
                        case_state = str(properties.get("state") or "").lower()
                        case_language = str(properties.get("language") or language).lower()
                        if case_state not in {"good", "bad"}:
                            continue
                        if case_language != language:
                            continue
                        url = case.get("download")
                        if not isinstance(url, str):
                            continue
                        zip_path = destination / f"{identifier}.zip"
                        try:
                            if not zip_path.is_file():
                                download_file(url, zip_path, timeout=90, max_bytes=max_zip)
                            parsed = _records_from_sard_zip(zip_path, case, properties, cwe_id)
                        except (DownloadError, zipfile.BadZipFile, OSError, ValueError) as exc:
                            skipped_large += 1
                            errors.append(f"{identifier}: {exc}")
                            zip_path.unlink(missing_ok=True)
                            continue
                        if not parsed:
                            continue
                        seen_ids.add(identifier)
                        downloaded += 1
                        kept += 1
                        records.extend(parsed)
    summary = {
        "records": len(records),
        "archives": downloaded,
        "skipped_or_failed": skipped_large,
        "errors": errors[:80],
        "error_count": len(errors),
    }
    return records, summary


def _run_properties(case: dict[str, Any]) -> dict[str, Any]:
    sarif = case.get("sarif") or {}
    runs = sarif.get("runs") or []
    if not runs:
        return {}
    properties = runs[0].get("properties") or {}
    return properties if isinstance(properties, dict) else {}


def _records_from_sard_zip(
    zip_path: Path,
    case: dict[str, Any],
    properties: dict[str, Any],
    queried_cwe: str,
) -> list[dict[str, Any]]:
    state = str(properties.get("state") or "").lower()
    label = 1 if state == "bad" else 0 if state == "good" else None
    if label is None:
        return []
    language = str(properties.get("language") or "").lower()
    if language not in {"java", "php", "python", "javascript"}:
        return []
    identifier = str(case.get("identifier"))
    description = str(properties.get("description") or "")
    # The query CWE is the one requested. The case description must mention it
    # or the SARIF taxa must include it. Otherwise the row is not used.
    taxa = _taxa_ids(case)
    description_match = queried_cwe.split("-")[-1] in description or queried_cwe in description
    if queried_cwe.split("-")[-1] not in taxa and not description_match:
        return []
    if queried_cwe not in CWE_NAMES:
        return []
    locations = _flaw_files(case)
    records: list[dict[str, Any]] = []
    with zipfile.ZipFile(zip_path) as archive:
        names = [name for name in archive.namelist() if not name.endswith("/")]
        chosen = [name for name in names if Path(name).name in locations or name in locations]
        if not chosen:
            chosen = _language_files(names, language)[:1]
        total_bytes = sum(archive.getinfo(name).file_size for name in chosen)
        if total_bytes > 400_000 or not chosen:
            return []
        for name in chosen:
            source = archive.read(name).decode("utf-8", errors="replace")
            if not source.strip():
                continue
            records.append(
                make_record(
                    sample_id=f"sard-{identifier}-{Path(name).stem}",
                    language=language,
                    cwe_id=queried_cwe,
                    label=label,
                    source_code=source,
                    explanation=(
                        f"NIST SARD test case {identifier} has metadata state '{state}' "
                        f"and description: {description[:400]}. "
                        "The binary label comes from that SARD state. It is not a new finding."
                    ),
                    remediation=REMEDIATION[queried_cwe],
                    provenance_source="nist-sard",
                    source_reference=str(case.get("link") or case.get("download")),
                    validation_status="sard_metadata",
                    validation_method="sard_test_case_state",
                    project_id=f"sard:{identifier}",
                    group_id=f"sard:{identifier}",
                    supervision_eligible=True,
                    extra_provenance={
                        "license": "SARD test case. See the NIST SARD record for the author and rights statement.",
                        "sard_identifier": identifier,
                        "sard_state": state,
                        "sard_status": properties.get("status"),
                        "author": properties.get("author"),
                        "file": name,
                        "real_world": False,
                        "family_id": f"sard:{identifier}",
                    },
                )
            )
    return records


def collect_additional_labeled_cases(config: dict[str, Any], destination: Path, raw_path: Path) -> dict[str, Any]:
    """Download more individually labeled SARD cases for the thin slices.

    Existing raw records are kept. New records are appended only when their
    SARD identifier was not already stored. A failed query is recorded and
    does not delete what was already collected.
    """
    from src.io_utils import iter_jsonl, write_jsonl

    existing = [record for _, record, error in iter_jsonl(raw_path) if record and not error] if raw_path.is_file() else []
    known = {
        str(record.get("provenance", {}).get("sard_identifier"))
        for record in existing
        if record.get("provenance", {}).get("sard_identifier")
    }
    gap_config = dict(config)
    gap_config["api_max_cases_per_query"] = int(config.get("gap_max_cases_per_query", 8))
    gap_config["api_max_pages"] = int(config.get("gap_max_pages", 2))
    language_records, language_summary = collect_sard_api(
        gap_config,
        destination,
        only_cwes=list(CWE_NAMES),
        only_languages=("php", "python", "javascript"),
        skip_identifiers=known,
    )
    java_records, java_summary = collect_sard_api(
        gap_config,
        destination,
        only_cwes=["CWE-502", "CWE-918", "CWE-287", "CWE-862", "CWE-798"],
        only_languages=("java",),
        skip_identifiers=known | {str(record["provenance"]["sard_identifier"]) for record in language_records},
    )
    added = language_records + java_records
    write_jsonl(raw_path, existing + added)
    return {
        "name": "nist-sard-api-expand",
        "status": "ok",
        "records": len(existing) + len(added),
        "existing_records": len(existing),
        "added_records": len(added),
        "languages": language_summary,
        "java_sparse_cwe": java_summary,
        "note": "Added records keep the SARD metadata label, license note, and identifier. No real-world record was invented.",
    }


def _taxa_ids(case: dict[str, Any]) -> set[str]:
    found: set[str] = set()
    blob = json.dumps(case.get("sarif") or {})
    for match in re.finditer(r'"id"\s*:\s*"(\d+)"', blob):
        found.add(match.group(1))
    return found


def _flaw_files(case: dict[str, Any]) -> set[str]:
    names: set[str] = set()
    blob = json.dumps(case.get("sarif") or {})
    for match in re.finditer(r'"uri"\s*:\s*"([^"]+)"', blob):
        names.add(Path(match.group(1)).name)
        names.add(match.group(1))
    return names


def _language_files(names: list[str], language: str) -> list[str]:
    suffixes = {"java": ".java", "php": ".php", "python": ".py", "javascript": ".js"}
    suffix = suffixes[language]
    return [name for name in names if name.endswith(suffix)]


def empty_zip_bytes() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w"):
        pass
    return buffer.getvalue()
