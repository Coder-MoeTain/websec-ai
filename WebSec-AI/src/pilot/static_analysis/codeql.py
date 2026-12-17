"""Run CodeQL against local source with a local, operator-selected query suite."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from src.io_utils import sha256_file, write_json
from src.pilot.static_analysis.codeql_sarif import parse_sarif

LANGUAGES = ("python", "javascript-typescript", "ruby")
VERSION_TIMEOUT_SECONDS = 30


def codeql_status() -> dict[str, Any]:
    return _probe(shutil.which("codeql"))


def _probe(binary: str | None) -> dict[str, Any]:
    if not binary:
        return {
            "tool": "codeql",
            "status": "unavailable",
            "version": None,
            "reason": "CodeQL CLI is not installed, so no CodeQL database was built.",
        }
    if Path(binary).suffix.lower() in {".cmd", ".bat", ".ps1"}:
        return {
            "tool": "codeql", "status": "unavailable", "version": None,
            "reason": "Use the CodeQL CLI executable, not a shell wrapper.",
        }
    started = time.monotonic()
    phase: dict[str, Any] = {"timeout_seconds": VERSION_TIMEOUT_SECONDS}
    result: dict[str, Any] = {
        "tool": "codeql", "status": "unavailable", "version": None, "version_probe": phase,
    }
    try:
        completed = subprocess.run(
            [binary, "version", "--format", "terse"], stdin=subprocess.DEVNULL,
            capture_output=True, encoding="utf-8", errors="replace", timeout=VERSION_TIMEOUT_SECONDS, check=False,
        )
    except subprocess.TimeoutExpired:
        phase["status"] = "timed_out"
        return {**result, "reason": "CodeQL version probe timed out."}
    except OSError as exc:
        phase["status"] = "failed"
        return {**result, "reason": f"Could not run CodeQL version probe: {exc}"}
    finally:
        phase["duration_seconds"] = time.monotonic() - started
    phase["exit_code"] = completed.returncode
    if completed.returncode != 0 or not completed.stdout.strip():
        phase["status"] = "failed"
        return {**result, "reason": ((completed.stderr or "").strip() or "CodeQL version probe failed.")[:1000]}
    phase["status"] = "completed"
    return {
        **result, "status": "available", "version": completed.stdout.strip(),
        "reason": "CLI is present. No database scan has been run.",
    }


def run_codeql(
    repository: Path, *, language: str, suite: Path, work_dir: Path, commit: str,
    timeout_seconds: int = 900,
) -> dict[str, Any]:
    """Create and analyze a fresh database. Preserve logs and original SARIF."""
    binary = shutil.which("codeql")
    probe = _probe(binary)
    if probe["status"] != "available" or binary is None:
        return {**probe, "findings": []}
    binary = str(Path(binary).absolute())

    repository, suite, work_dir = (Path(value).resolve() for value in (repository, suite, work_dir))
    result: dict[str, Any] = {
        "tool": "codeql", "tool_version": probe["version"], "repository": repository.name,
        "language": language, "commit": commit, "status": "not_run", "findings": [], "phases": {},
    }
    if "version_probe" in probe:
        result["version_probe"] = probe["version_probe"]
    if language not in LANGUAGES or not commit.strip() or not 1 <= timeout_seconds <= 3600:
        return {**result, "reason": "Supply a supported language, source revision, and timeout from 1 to 3600 seconds."}
    if not repository.is_dir() or not suite.is_file() or suite.suffix.lower() not in {".ql", ".qls"}:
        return {**result, "reason": "Supply a local source directory and a local .ql or .qls file."}
    if work_dir.is_relative_to(repository):
        return {**result, "reason": "Use a CodeQL work directory outside the source tree."}
    try:
        suite_sha = sha256_file(suite)
        work_dir.mkdir(parents=True, exist_ok=True)
        run_dir = Path(tempfile.mkdtemp(prefix="codeql-", dir=work_dir))
    except OSError as exc:
        return {**result, "status": "failed", "reason": f"Could not prepare CodeQL inputs: {exc}"}

    db = run_dir / "database"
    sarif = run_dir / "results.sarif"
    result.update(run_dir=str(run_dir), database=str(db), query_suite=suite.name, query_suite_sha256=suite_sha)
    create = [
        binary, "database", "create", f"--source-root={repository}", f"--language={language}",
        "--build-mode=none", "--threads=2", "--", str(db),
    ]
    analyze = [
        binary, "database", "analyze", "--format=sarifv2.1.0", f"--output={sarif}",
        "--no-download", "--threads=2", "--", str(db), f"path:{suite}",
    ]
    phase = _run_phase(create, run_dir / "create.log", timeout_seconds)
    result["phases"]["database_create"] = phase
    if phase["status"] == "timed_out":
        return {**result, "status": "failed", "reason": "CodeQL database creation timed out. See the creation log."}
    if phase["status"] != "completed" or not (db / "codeql-database.yml").is_file():
        return {**result, "status": "failed", "reason": "CodeQL did not produce a usable database. See the creation log."}
    phase = _run_phase(analyze, run_dir / "analyze.log", timeout_seconds)
    result["phases"]["database_analyze"] = phase
    if phase["status"] == "timed_out":
        return {**result, "status": "failed", "reason": "CodeQL query execution timed out. See the analysis log."}
    if phase["status"] != "completed":
        return {**result, "status": "failed", "reason": "CodeQL query execution did not complete. See the analysis log."}
    try:
        if sha256_file(suite) != suite_sha:
            raise ValueError("The query suite changed during execution.")
        findings, errors, sarif_sha = parse_sarif(sarif, repository, commit=commit)
        for finding in findings:
            finding["evidence_ref"] = f"{run_dir.name}/{finding['evidence_ref']}"
    except (OSError, ValueError) as exc:
        return {**result, "status": "failed", "reason": f"Could not import CodeQL SARIF: {exc}"}
    return {
        **result, "status": "partial" if errors else "recorded",
        "sarif": str(sarif), "sarif_sha256": sarif_sha,
        "findings": findings, "errors": errors,
        "reason": "Some CodeQL results could not be verified against local source." if errors else None,
    }


def _run_phase(args: list[str], log: Path, timeout: int) -> dict[str, Any]:
    started = time.monotonic()
    result: dict[str, Any] = {"log": log.name, "timeout_seconds": timeout}
    try:
        with log.open("wb") as handle:
            completed = subprocess.run(
                args, stdin=subprocess.DEVNULL, stdout=handle, stderr=subprocess.STDOUT,
                cwd=log.parent, check=False, timeout=timeout,
            )
        result.update(status="completed" if completed.returncode == 0 else "failed", exit_code=completed.returncode)
    except subprocess.TimeoutExpired:
        result["status"] = "timed_out"
    except OSError as exc:
        result.update(status="failed", reason=str(exc))
    return {**result, "duration_seconds": time.monotonic() - started}


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__, prog="python -m src.pilot.static_analysis codeql")
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument("--language", choices=LANGUAGES, required=True)
    parser.add_argument("--suite", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--commit", required=True, help="Revision identifier supplied by the source operator")
    parser.add_argument("--timeout-seconds", type=int, default=900, help="Maximum duration of database creation and analysis, each")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.output.suffix.lower() != ".json" or args.output.resolve().is_relative_to(args.repository.resolve()):
        parser.error("--output must be a .json file outside the source tree.")
    result = run_codeql(
        args.repository, language=args.language, suite=args.suite, work_dir=args.work_dir,
        commit=args.commit, timeout_seconds=args.timeout_seconds,
    )
    write_json(args.output, result)
    print(f"CodeQL {result['status']}: {len(result['findings'])} observations saved to {args.output}")
    if result["status"] != "recorded":
        parser.exit(1, f"{result.get('reason') or 'The analysis did not complete.'}\n")
