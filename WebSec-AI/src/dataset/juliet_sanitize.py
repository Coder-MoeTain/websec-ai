"""Sanitize Juliet extracts for evaluation without label-leaking artifacts.

Labels are derived from method names / comments during collection, but those
same cues must not remain in ``source_code`` fed to the model. This module
removes benchmark metadata while preserving executable statements.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from copy import deepcopy
from pathlib import Path
from typing import Any

from src.io_utils import iter_jsonl, sha256_file, write_json, write_jsonl
from src.paths import DATA_DIR, REPORTS_DIR


FORBIDDEN_MARKERS = (
    "POTENTIAL FLAW",
    "FIX:",
    "TEMPLATE GENERATED",
    "Label Definition File",
    "Template File",
    "BadSource",
    "GoodSource",
    "BadSink",
    "GoodSink",
    "Flow Variant",
    "INCIDENTAL:",
    "AbstractTestCase",
    "testcasesupport",
    "SupportBase",
)

# Executable security-relevant call/type patterns that must survive sanitization
# when present in non-comment code (filenames/comments do not count).
SECURITY_OP_PATTERNS = (
    r"System\.getenv\s*\(",
    r"Runtime\.getRuntime\s*\(",
    r"\bnew\s+ProcessBuilder\b",
    r"\bFileInputStream\b",
    r"\bFileOutputStream\b",
    r"\bCipher\b",
    r"\bSecretKeySpec\b",
    r"\bMessageDigest\b",
    r"\bPreparedStatement\b",
    r"\.createStatement\s*\(",
    r"\.executeQuery\s*\(",
    r"\.getParameter\s*\(",
    r"\.getCookies\s*\(",
    r"\bObjectInputStream\b",
    r"\bURLConnection\b",
    r"\bHttpURLConnection\b",
)


def _strip_comments_for_scan(source: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", source, flags=re.DOTALL)
    text = re.sub(r"//.*?$", " ", text, flags=re.MULTILINE)
    return text


def sanitize_juliet_source(source: str, *, sample_id: str | None = None) -> dict[str, Any]:
    """Return sanitized source plus a removal audit. Does not change labels."""
    original = source or ""
    text = original.replace("\r\n", "\n").replace("\r", "\n")
    removals: list[str] = []

    # Drop large template / description block comments at file head.
    def _drop_block_comment(match: re.Match[str]) -> str:
        body = match.group(0)
        if any(
            marker in body
            for marker in (
                "TEMPLATE GENERATED",
                "Label Definition File",
                "Template File",
                "@description",
                "BadSource",
                "GoodSource",
                "BadSink",
                "GoodSink",
                "POTENTIAL FLAW",
                "FIX:",
                "INCIDENTAL:",
                "CWE:",
                "Flow Variant",
            )
        ):
            removals.append("block_comment_metadata")
            return "\n"
        return body

    text = re.sub(r"/\*.*?\*/", _drop_block_comment, text, flags=re.DOTALL)

    # Drop single-line comments that are labeling metadata.
    cleaned_lines: list[str] = []
    for line in text.split("\n"):
        stripped = line.lstrip()
        if stripped.startswith("//") and any(
            marker in line
            for marker in (
                "POTENTIAL FLAW",
                "FIX:",
                "INCIDENTAL",
                "BadSource",
                "GoodSource",
                "BadSink",
                "GoodSink",
                "CWE",
                "TEMPLATE",
                "Label Definition",
            )
        ):
            removals.append("line_comment_metadata")
            continue
        # Inline trailing comments with label cues.
        if "/*" in line and any(m in line for m in ("POTENTIAL FLAW", "FIX:", "INCIDENTAL:", "CWE ")):
            line = re.sub(r"/\*.*?\*/", "", line)
            removals.append("inline_comment_metadata")
        cleaned_lines.append(line)
    text = "\n".join(cleaned_lines)

    # Drop Juliet harness imports that leak benchmark packaging.
    def _drop_harness_import(match: re.Match[str]) -> str:
        removals.append("testcasesupport_import")
        return ""

    text = re.sub(
        r"(?m)^\s*import\s+testcasesupport[^;]*;\s*\n?",
        _drop_harness_import,
        text,
    )

    # Neutral package / class names (remove CWE identifiers from type namespace).
    if re.search(r"(?m)^package\s+[\w.]+;", text):
        text = re.sub(r"(?m)^package\s+[\w.]+;", "package testcase.sample;", text, count=1)
        removals.append("package_cwe_identifier")
    class_match = re.search(
        r"(?m)^((?:public\s+)?(?:abstract\s+|final\s+)?)class\s+(\w+)(\s+extends\s+\w+)?(\s+implements\s+[\w.\s,]+)?(\s*\{)",
        text,
    )
    stable = _stable_class_name(sample_id or text)
    if class_match:
        # Drop extends AbstractTestCase / similar harness bases entirely rather than
        # inventing an undefined SupportBase type that cannot compile.
        text = (
            text[: class_match.start()]
            + f"{class_match.group(1)}class {stable}"
            + (class_match.group(4) or "")
            + class_match.group(5)
            + text[class_match.end() :]
        )
        removals.append("class_cwe_identifier")
        if class_match.group(3):
            removals.append("extends_abstract_testcase")

    # Collect method / field identifiers that leak good/bad naming.
    method_names = set(re.findall(r"\b((?:bad|good)\w*)\s*\(", text))
    field_names = set(re.findall(r"\b((?:bad|good)\w*)\b", text))
    rename_map: dict[str, str] = {}
    for index, name in enumerate(sorted(method_names | field_names)):
        if name in {"good", "bad"} or name.startswith("good") or name.startswith("bad"):
            rename_map[name] = f"routine{index}"

    # Longest-first replacement to avoid partial overlaps.
    for old in sorted(rename_map.keys(), key=len, reverse=True):
        new = rename_map[old]
        text = re.sub(rf"\b{re.escape(old)}\b", new, text)
        removals.append(f"rename:{old}->{new}")

    # Scrub residual CWE tokens in identifiers (class already handled; catch leftovers).
    if re.search(r"\bCWE\d+", text, flags=re.IGNORECASE):
        text = re.sub(r"\bCWE_?\d+\w*", "CaseId", text, flags=re.IGNORECASE)
        removals.append("cwe_token_scrub")

    # Collapse excessive blank lines.
    text = re.sub(r"\n{3,}", "\n\n", text).strip() + "\n"

    # Repair truncated extracts from the historical METHOD_RE bug (parameter list
    # [^;]* latched onto if (true) and dropped the method's closing braces).
    opens = text.count("{")
    closes = text.count("}")
    if opens > closes:
        text = text.rstrip() + ("\n" + ("}" * (opens - closes)) + "\n")
        removals.append(f"brace_balance_repair:+{opens - closes}")

    original_code = _strip_comments_for_scan(original)
    sanitized_code = _strip_comments_for_scan(text)
    surviving_ops = []
    removed_ops = []
    for pattern in SECURITY_OP_PATTERNS:
        in_original = re.search(pattern, original_code) is not None
        in_sanitized = re.search(pattern, sanitized_code) is not None
        if in_original and in_sanitized:
            surviving_ops.append(pattern)
        elif in_original and not in_sanitized:
            removed_ops.append(pattern)

    residual = [marker for marker in FORBIDDEN_MARKERS if marker in text]
    # Also flag leftover good/bad method definitions / CWE type names.
    if re.search(r"\b(?:public|private|protected)\s+(?:static\s+)?[\w<>,\[\]]+\s+(?:bad|good)\w*\s*\(", text):
        residual.append("good_bad_method_definition")
    if re.search(r"\bCWE\d+", text, flags=re.IGNORECASE):
        residual.append("CWE_identifier")
    if re.search(r"\b(?:bad|good)\w*\s*\(", text):
        residual.append("good_bad_call_site")

    return {
        "source_code": text,
        "removals": sorted(set(removals)),
        "rename_map": rename_map,
        "residual_markers": residual,
        "security_ops_preserved": surviving_ops,
        "security_ops_removed": removed_ops,
        "chars_before": len(original),
        "chars_after": len(text),
        "ok": len(residual) == 0 and not removed_ops,
    }


def _stable_class_name(seed: str) -> str:
    digest = hashlib.sha1(seed.encode("utf-8")).hexdigest()[:8]
    return f"SampleCase{digest}"


def build_sanitized_juliet_split(
    source_path: Path | None = None,
    destination: Path | None = None,
) -> dict[str, Any]:
    source_path = source_path or (DATA_DIR / "splits" / "external_juliet.jsonl")
    destination = destination or (DATA_DIR / "splits" / "external_juliet_sanitized.jsonl")
    rows = [r for _, r, e in iter_jsonl(source_path) if r and not e]
    sanitized_rows: list[dict[str, Any]] = []
    audits: list[dict[str, Any]] = []
    failures = 0
    for record in rows:
        result = sanitize_juliet_source(str(record.get("source_code") or ""), sample_id=str(record.get("sample_id")))
        copy = deepcopy(record)
        # Labels / provenance stay on the record but are not part of source_code.
        copy["source_code"] = result["source_code"]
        copy["provenance"] = {
            **(copy.get("provenance") or {}),
            "sanitized_for_evaluation": True,
            "original_split": "external_juliet",
            "sanitizer": "src.dataset.juliet_sanitize",
        }
        copy["code_location"] = {
            "start_line": 1,
            "end_line": max(1, result["source_code"].count("\n")),
        }
        sanitized_rows.append(copy)
        audits.append(
            {
                "sample_id": record.get("sample_id"),
                "label": int(record["label"]),
                "ok": result["ok"],
                "residual_markers": result["residual_markers"],
                "security_ops_removed": result["security_ops_removed"],
                "security_ops_preserved": result["security_ops_preserved"],
                "chars_before": result["chars_before"],
                "chars_after": result["chars_after"],
                "rename_map": result["rename_map"],
            }
        )
        if not result["ok"]:
            failures += 1

    write_jsonl(destination, sanitized_rows)
    audit_path = REPORTS_DIR / "evaluation" / "juliet_sanitization_audit.json"
    report = {
        "status": "completed",
        "source_path": str(source_path.as_posix()),
        "destination_path": str(destination.as_posix()),
        "records": len(sanitized_rows),
        "failures": failures,
        "source_sha256": sha256_file(source_path) if source_path.is_file() else None,
        "destination_sha256": sha256_file(destination) if destination.is_file() else None,
        "policy": {
            "labels_outside_model_input": True,
            "original_split_preserved": True,
            "linked_by_sample_id": True,
        },
        "audits": audits,
    }
    write_json(audit_path, report)
    (REPORTS_DIR / "evaluation" / "juliet_sanitization_report.md").write_text(_sanitization_markdown(report), encoding="utf-8")
    return report


def assert_sanitized(source: str) -> None:
    result = sanitize_juliet_source(source)
    if result["residual_markers"]:
        raise AssertionError(f"Residual markers remain: {result['residual_markers']}")
    if result["security_ops_removed"]:
        raise AssertionError(f"Security ops removed: {result['security_ops_removed']}")


def _sanitization_markdown(report: dict[str, Any]) -> str:
    failures = report.get("failures")
    return f"""# Juliet sanitization report

Sanitized evaluation inputs remove benchmark labeling artifacts while preserving executable statements.
Original `external_juliet.jsonl` is left unchanged for reproducibility.

- Records: {report.get('records')}
- Sanitization failures (residual markers or dropped security ops): {failures}
- Destination: `{report.get('destination_path')}`
- Destination SHA-256: `{report.get('destination_sha256')}`
- Source SHA-256: `{report.get('source_sha256')}`

## Removed artifact classes

- TEMPLATE / Label Definition / Template File metadata comments
- POTENTIAL FLAW / FIX / INCIDENTAL label comments
- BadSource / GoodSource / BadSink / GoodSink documentation
- CWE identifiers in package and class names
- good*/bad* method and field name cues
- AbstractTestCase extends clause (removed; no undefined SupportBase stub)
- testcasesupport harness imports
- Missing closing braces from historical extract truncation (balanced only)

## Integrity policy

- Ground-truth labels remain on JSONL records, outside `source_code`
- Original and sanitized rows share stable `sample_id`
- Historical raw Juliet evaluation artifacts are not overwritten
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Build sanitized Juliet evaluation split.")
    parser.add_argument("--source", default=None)
    parser.add_argument("--destination", default=None)
    args = parser.parse_args()
    report = build_sanitized_juliet_split(
        Path(args.source) if args.source else None,
        Path(args.destination) if args.destination else None,
    )
    print(json.dumps({"status": report["status"], "records": report["records"], "failures": report["failures"]}, indent=2))


if __name__ == "__main__":
    main()
