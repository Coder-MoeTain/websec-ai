"""Run Semgrep when the binary is installed and normalize its JSON."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


def semgrep_binary() -> str | None:
    found = shutil.which("semgrep")
    if found:
        return found
    scripts = Path(sys.executable).resolve().parent / "Scripts" / "semgrep.exe"
    if scripts.is_file():
        return str(scripts)
    return None


def semgrep_status() -> dict[str, Any]:
    binary = semgrep_binary()
    if not binary:
        return {"tool": "semgrep", "status": "unavailable", "version": None, "reason": "semgrep is not installed"}
    try:
        completed = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"tool": "semgrep", "status": "unavailable", "version": None, "reason": str(exc)}
    version = (completed.stdout or completed.stderr).strip().splitlines()
    if completed.returncode != 0:
        return {"tool": "semgrep", "status": "unavailable", "version": None, "reason": version[-1] if version else "semgrep --version failed"}
    return {"tool": "semgrep", "status": "available", "version": version[-1] if version else None, "binary": binary}


def run_semgrep(repository: Path, *, config: str, commit: str | None = None) -> dict[str, Any]:
    status = semgrep_status()
    if status["status"] != "available":
        return {**status, "findings": [], "commit": commit}
    repository = Path(repository).resolve()
    if not repository.is_dir():
        return {**status, "status": "not_run", "findings": [], "commit": commit, "reason": "repository path does not exist"}
    rules = Path(config).resolve()
    if not rules.is_file() or rules.suffix.lower() not in {".yaml", ".yml"}:
        return {**status, "status": "not_run", "findings": [], "commit": commit, "reason": "Supply a local Semgrep ruleset file (.yml or .yaml)."}
    started = time.monotonic()
    try:
        completed = subprocess.run(
            [status["binary"], "scan", "--config", str(rules), "--json", "--quiet",
             "--metrics", "off", "--disable-version-check", str(repository)],
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            **status, "status": "failed", "findings": [], "commit": commit,
            "reason": str(exc), "duration_seconds": time.monotonic() - started,
        }
    result = {
        **status, "status": "failed", "commit": commit, "config": config,
        "duration_seconds": time.monotonic() - started, "exit_code": completed.returncode, "findings": [],
    }
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return {**result, "reason": "Semgrep did not return JSON.", "diagnostic": completed.stderr.strip()}
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list) or not isinstance(payload.get("errors"), list):
        return {**result, "reason": "Semgrep returned an unexpected result shape."}
    errors = list(payload["errors"])
    findings = []
    for item in payload["results"]:
        try:
            findings.append(_normalize(item, repository, commit, str(rules)))
        except (AttributeError, KeyError, OSError, TypeError, ValueError):
            errors.append({"message": "Semgrep returned a malformed finding or a source path outside the project."})
    if completed.returncode not in {0, 1}:
        return {**result, "reason": "Semgrep exited unsuccessfully.", "diagnostic": completed.stderr.strip(), "errors": errors}
    return {
        **result, "status": "partial" if errors else "recorded",
        "reason": "Semgrep reported incomplete analysis." if errors else None,
        "errors": errors, "findings": findings,
    }


def _normalize(result: dict[str, Any], repository: Path, commit: str | None, config: str) -> dict[str, Any]:
    extra = result.get("extra") or {}
    start = (result.get("start") or {}).get("line")
    end = (result.get("end") or {}).get("line") or start
    metadata = extra.get("metadata") or {}
    cwe = metadata.get("cwe")
    if isinstance(cwe, list):
        cwe = cwe[0] if cwe else None
    path = Path(result["path"])
    if not path.is_absolute():
        cwd_path = path.resolve()
        path = cwd_path if cwd_path.is_relative_to(repository) else repository / path
    path = path.resolve()
    relative = path.relative_to(repository).as_posix()
    if not path.is_file():
        raise ValueError("The reported source file is missing.")
    rule_id = _rule_id(result.get("check_id"), config)
    snippet = _snippet(extra.get("lines"), path, start, end)
    evidence = extra.get("fingerprint")
    if not evidence or str(evidence).strip().lower() == "requires login":
        evidence = f"semgrep/{rule_id}:{relative}:{start}"
    return {
        "finding_id": evidence,
        "rule_id": rule_id,
        "cwe": cwe,
        "repository": repository.name,
        "commit": commit,
        "path": relative,
        "start_line": start,
        "end_line": end,
        "snippet": snippet,
        "severity": extra.get("severity"),
        "confidence": metadata.get("confidence"),
        "evidence_ref": evidence,
        "message": extra.get("message"),
    }


def _rule_id(check_id: str | None, config: str) -> str | None:
    if not check_id:
        return None
    config_path = Path(config)
    if config_path.is_file():
        prefix = str(config_path.parent.resolve()).replace("\\", ".").replace("/", ".").replace(":", "")
        marker = prefix + "."
        if check_id.startswith(marker):
            return check_id[len(marker):]
    return check_id


def _snippet(lines: Any, path: Path, start: Any, end: Any) -> str | None:
    text = str(lines or "").strip()
    if text and text.lower() != "requires login":
        return text
    if not isinstance(start, int) or not path.is_file():
        return None
    stop = end if isinstance(end, int) else start
    selected = path.read_text(encoding="utf-8", errors="replace").splitlines()[start - 1:stop]
    return "\n".join(selected) or None


def main() -> None:
    from src.io_utils import write_json

    parser = argparse.ArgumentParser(description="Analyze a local source tree with an operator-supplied Semgrep ruleset.")
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument("--rules", required=True, help="Local .yml or .yaml ruleset")
    parser.add_argument("--commit", help="Commit identifier for the inspected source snapshot")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = run_semgrep(args.repository, config=args.rules, commit=args.commit)
    write_json(args.output, result)
    print(f"Semgrep {result['status']}: {len(result['findings'])} observations saved to {args.output}")
    if result["status"] != "recorded":
        parser.exit(1, f"{result.get('reason') or 'The analysis did not complete.'}\n")


if __name__ == "__main__":
    main()
