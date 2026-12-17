"""Normalize local CodeQL SARIF without opening paths outside the source tree."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit
from urllib.request import url2pathname

MAX_SARIF_BYTES = 64 * 1024 * 1024
MAX_SOURCE_BYTES = 1024 * 1024
SOURCE_ROOT_IDS = {None, "%SRCROOT%", "SRCROOT"}


def parse_sarif(
    sarif: Path, repository: Path, *, commit: str,
) -> tuple[list[dict[str, Any]], list[str], str]:
    repository = repository.resolve()
    with sarif.open("rb") as handle:
        raw = handle.read(MAX_SARIF_BYTES + 1)
    if len(raw) > MAX_SARIF_BYTES:
        raise ValueError("The CodeQL SARIF report exceeds the import limit.")
    payload = json.loads(raw)
    runs = payload.get("runs") if isinstance(payload, dict) and payload.get("version") == "2.1.0" else None
    if not isinstance(runs, list) or not runs:
        raise ValueError("Expected CodeQL SARIF 2.1.0 with at least one run.")

    findings: dict[str, dict[str, Any]] = {}
    errors = []
    for run_index, run in enumerate(runs):
        run = _object(run)
        driver = _object(_object(run.get("tool")).get("driver"))
        results = run.get("results", [])
        if str(driver.get("name", "")).casefold() != "codeql" or not isinstance(results, list):
            raise ValueError("Unexpected CodeQL SARIF run or results.")
        invocations = list(map(_object, _items(run.get("invocations"))))
        if any(entry.get("executionSuccessful") is False for entry in invocations):
            errors.append(f"Run {run_index}: SARIF records an unsuccessful invocation.")
        if any(_object(item).get("level") == "error" for invocation in invocations
               for item in _items(invocation.get("toolExecutionNotifications"))):
            errors.append(f"Run {run_index}: SARIF records a tool execution error.")
        rules = {}
        for component in [driver, *_items(_object(run.get("tool")).get("extensions"))]:
            for rule in map(_object, _items(_object(component).get("rules"))):
                if isinstance(rule.get("id"), str):
                    rules.setdefault(rule["id"], rule)
        for result_index, result in enumerate(results):
            ref = f"{sarif.name}#/runs/{run_index}/results/{result_index}"
            try:
                row = _finding(_object(result), rules, repository, commit, ref)
            except (OSError, RuntimeError, ValueError):
                errors.append(f"{ref}: invalid or out-of-project primary source evidence.")
                continue
            findings.setdefault(row["finding_id"], row)
    return list(findings.values()), errors, hashlib.sha256(raw).hexdigest()


def _finding(
    result: dict[str, Any], rules: dict[str, dict[str, Any]], repository: Path, commit: str, ref: str,
) -> dict[str, Any]:
    rule_id = result.get("ruleId")
    locations = _items(result.get("locations"))
    if not isinstance(rule_id, str) or not rule_id.strip() or not locations:
        raise ValueError("Missing query or location.")
    primary = _physical(locations[0], repository)
    if not primary:
        raise ValueError("Missing source location.")
    message = _object(result.get("message")).get("text") or _object(result.get("message")).get("markdown")
    if not isinstance(message, str):
        raise ValueError("Missing alert message.")
    rule = rules.get(rule_id, {})
    properties = _object(rule.get("properties"))
    cwe = next((f"CWE-{int(match[1])}" for tag in _items(properties.get("tags"))
                if (match := re.fullmatch(r"external/cwe/cwe-(\d{1,6})", str(tag), re.I))), None)
    path = (repository / primary["path"]).resolve()
    if not path.is_relative_to(repository) or not path.is_file():
        raise ValueError("Primary source is not an in-project file.")
    with path.open("rb") as source:
        raw = source.read(MAX_SOURCE_BYTES + 1)
    if len(raw) > MAX_SOURCE_BYTES:
        raise ValueError("Primary source exceeds the snippet limit.")
    source_lines = raw.decode("utf-8", errors="replace").split("\n")
    lo, hi = primary["start_line"], primary["end_line"]
    snippet = "\n".join(source_lines[lo - 1:min(hi, lo + 49)])[:8192].strip()
    if hi > len(source_lines) or not snippet:
        raise ValueError("No matching source snippet.")
    level = result.get("level") or _object(rule.get("defaultConfiguration")).get("level")
    identity = json.dumps([rule_id, primary, message], sort_keys=True, ensure_ascii=True)
    traces = []
    for flow in map(_object, _items(result.get("codeFlows"))):
        for thread in map(_object, _items(flow.get("threadFlows"))):
            steps = [_physical(_object(step).get("location"), repository)
                     for step in _items(thread.get("locations"))]
            if any(steps):
                traces.append({"source": steps[0], "sink": steps[-1]})
    return {
        **primary,
        "finding_id": f"codeql/{hashlib.sha256(identity.encode()).hexdigest()}",
        "rule_id": rule_id, "tool": "codeql", "repository": repository.name, "commit": commit,
        "title": _object(rule.get("shortDescription")).get("text") or rule_id,
        "message": message,
        "severity": {"error": "high", "warning": "medium", "note": "low"}.get(str(level)),
        "sarif_level": level, "security_severity": properties.get("security-severity"),
        "confidence": properties.get("precision"), "cwe": cwe,
        "dataflow": traces, "snippet": snippet, "evidence_ref": ref,
    }


def _physical(location: Any, repository: Path) -> dict[str, Any] | None:
    physical = _object(_object(location).get("physicalLocation"))
    artifact = _object(physical.get("artifactLocation"))
    region = _object(physical.get("region"))
    uri = artifact.get("uri")
    base = artifact.get("uriBaseId")
    if not isinstance(uri, str) or not uri or not (base is None or isinstance(base, str) and base in SOURCE_ROOT_IDS):
        return None
    try:
        parsed = urlsplit(uri)
        if parsed.scheme not in {"", "file"} or parsed.netloc or parsed.query or parsed.fragment:
            return None
        decoded = unquote(parsed.path) if not parsed.scheme else url2pathname(parsed.path)
        if not decoded or "\x00" in decoded or decoded.startswith(("//", "\\\\")):
            return None
        path = (repository / decoded).resolve()
        relative = path.relative_to(repository).as_posix()
    except (OSError, RuntimeError, ValueError):
        return None
    start = region.get("startLine")
    end = region.get("endLine", start)
    if type(start) is not int or type(end) is not int or not 1 <= start <= end:
        return None
    location_view = {"path": relative, "start_line": start, "end_line": end}
    for key, sarif_key in (("start_column", "startColumn"), ("end_column", "endColumn")):
        column = region.get(sarif_key)
        if type(column) is int and column > 0:
            location_view[key] = column
    return location_view


def _object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _items(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []
