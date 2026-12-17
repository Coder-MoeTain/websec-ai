"""Semgrep rule-test collector.

``ruleid`` and ``ok`` comments are rule-test annotations. They say whether a
Semgrep rule is expected to match. They are stored as unverified records and
are excluded from the supervised split unless configuration explicitly says
otherwise. The repository license is the Semgrep Rules License v1.0, which
permits internal non-competing use and does not grant a general right to
redistribute the rules in another product.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from src.constants import CWE_NAMES, REMEDIATION
from src.dataset.records import make_record

CWE_RE = re.compile(r"CWE-(\d+)")
ANNOTATION_RE = re.compile(r"(?://|#)\s*(ruleid|ok|todoruleid|todook)\s*:\s*([A-Za-z0-9_.:-]+)")
LANGUAGE_BY_SUFFIX = {
    ".php": "php",
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".java": "java",
}


def collect_rules(root: Path, commit: str | None, include_in_supervised: bool, max_samples: int) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if not root.is_dir():
        raise FileNotFoundError(f"Semgrep rules checkout not found: {root}")
    records: list[dict[str, Any]] = []
    rule_files = 0
    skipped_license_note = 0
    for rule_path in sorted(root.rglob("*.yaml")):
        if rule_path.name.startswith("."):
            continue
        parsed = _load_rule(rule_path)
        if parsed is None:
            continue
        rule_files += 1
        for rule in parsed:
            if len(records) >= max_samples:
                break
            metadata = rule.get("metadata") or {}
            cwe_id = _cwe_from_metadata(metadata.get("cwe"))
            if cwe_id is None:
                continue
            rule_id = str(rule.get("id") or "")
            test_path = _find_test(rule_path)
            if test_path is None or not rule_id:
                continue
            language = LANGUAGE_BY_SUFFIX.get(test_path.suffix.lower())
            if language is None:
                continue
            snippets = extract_annotations(test_path.read_text(encoding="utf-8", errors="replace"), rule_id)
            license_name = metadata.get("license") or "Semgrep Rules License v1.0"
            for snippet in snippets:
                if len(records) >= max_samples:
                    break
                label = snippet["label"]
                verified = False
                records.append(
                    make_record(
                        sample_id=f"semgrep-{rule_path.stem}-{snippet['line']}-{snippet['kind']}",
                        language=language,
                        cwe_id=cwe_id,
                        label=label,
                        source_code=snippet["code"],
                        code_location=snippet["location"],
                        explanation=(
                            f"Semgrep test annotation '{snippet['kind']}' for rule {rule_id}. "
                            "This marks whether the rule is expected to match. It is not an independent "
                            "vulnerability determination, so the record stays unverified."
                        ),
                        remediation=REMEDIATION[cwe_id],
                        provenance_source="semgrep-rules",
                        source_reference=f"{test_path.as_posix()}#L{snippet['line']}",
                        validation_status="unverified",
                        validation_method="semgrep_rule_annotation",
                        project_id="semgrep-rules",
                        group_id="semgrep-rules",
                        supervision_eligible=bool(include_in_supervised and verified and label in (0, 1)),
                        extra_provenance={
                            "license": str(license_name),
                            "commit": commit,
                            "rule_id": rule_id,
                            "rule_file": rule_path.as_posix(),
                            "redistribution_allowed": False,
                            "real_world": False,
                            "family_id": f"semgrep:{rule_path.stem}",
                        },
                        extra_validation={"reason": "rule_test_annotation_is_not_independent_ground_truth"},
                    )
                )
                skipped_license_note += 1
        if len(records) >= max_samples:
            break
    summary = {
        "yaml_files_seen": rule_files,
        "records": len(records),
        "supervised": include_in_supervised,
        "max_samples": max_samples,
        "license": "Semgrep Rules License v1.0",
        "cap_reached": len(records) >= max_samples,
    }
    return records, summary


def extract_annotations(source: str, rule_id: str) -> list[dict[str, Any]]:
    lines = source.splitlines()
    hits: list[tuple[int, str]] = []
    for index, line in enumerate(lines):
        match = ANNOTATION_RE.search(line)
        if not match:
            continue
        kind, found_id = match.group(1), match.group(2)
        if found_id != rule_id:
            continue
        hits.append((index, kind))
    snippets: list[dict[str, Any]] = []
    for position, (index, kind) in enumerate(hits):
        end = hits[position + 1][0] if position + 1 < len(hits) else min(len(lines), index + 25)
        start = index
        chunk = "\n".join(lines[start:end]).strip()
        if not chunk:
            continue
        if kind in {"todoruleid", "todook"}:
            label = None
        elif kind == "ruleid":
            label = 1
        elif kind == "ok":
            label = 0
        else:
            label = None
        snippets.append(
            {
                "kind": kind,
                "label": label,
                "line": index + 1,
                "code": chunk + "\n",
                "location": {"start_line": 1, "end_line": max(1, chunk.count("\n") + 1)},
            }
        )
    return snippets


def _cwe_from_metadata(value: Any) -> str | None:
    if value is None:
        return None
    texts = value if isinstance(value, list) else [value]
    found: list[str] = []
    for text in texts:
        for match in CWE_RE.finditer(str(text)):
            cwe_id = f"CWE-{int(match.group(1))}"
            if cwe_id in CWE_NAMES:
                found.append(cwe_id)
    unique = list(dict.fromkeys(found))
    if len(unique) == 1:
        return unique[0]
    return None


def _find_test(rule_path: Path) -> Path | None:
    for suffix in LANGUAGE_BY_SUFFIX:
        candidate = rule_path.with_suffix(suffix)
        if candidate.is_file():
            return candidate
    return None


def _load_rule(path: Path) -> list[dict[str, Any]] | None:
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace"))
    except yaml.YAMLError:
        return None
    if not isinstance(loaded, dict):
        return None
    rules = loaded.get("rules")
    if not isinstance(rules, list):
        return None
    return [rule for rule in rules if isinstance(rule, dict)]
