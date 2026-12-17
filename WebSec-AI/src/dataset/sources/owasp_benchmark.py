"""Parse OWASP Benchmark Java and Python expected-results files and test cases."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

from src.constants import CWE_NAMES, REMEDIATION
from src.dataset.records import make_record

JAVA_PROJECT_ID = "owasp-benchmark-java"
JAVA_RESULTS_NAME = "expectedresults-1.2.csv"
JAVA_TEST_DIR = Path("src/main/java/org/owasp/benchmark/testcode")
JAVA_LICENSE = "GPL-2.0-only"
JAVA_VERSION = "1.2"
JAVA_REPO = "https://github.com/OWASP-Benchmark/BenchmarkJava"

PYTHON_PROJECT_ID = "owasp-benchmark-python"
PYTHON_RESULTS_NAME = "expectedresults-0.1.csv"
PYTHON_TEST_DIR = Path("testcode")
PYTHON_LICENSE = "GPL-3.0"
PYTHON_VERSION = "0.1"
PYTHON_REPO = "https://github.com/OWASP-Benchmark/BenchmarkPython"


def parse_expected_results(csv_path: Path) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    with csv_path.open(encoding="utf-8", newline="") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = next(csv.reader([line]))
            if len(parts) < 4:
                continue
            rows.append(
                {
                    "test_name": parts[0].strip(),
                    "category": parts[1].strip(),
                    "real_vulnerability": parts[2].strip().lower(),
                    "cwe_number": parts[3].strip(),
                }
            )
    return rows


def collect_benchmark(root: Path, commit: str | None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Collect the Java OWASP Benchmark (existing API)."""
    return _collect_suite(
        root=root,
        commit=commit,
        language="java",
        extension=".java",
        results_name=JAVA_RESULTS_NAME,
        test_dir=JAVA_TEST_DIR,
        project_id=JAVA_PROJECT_ID,
        license_id=JAVA_LICENSE,
        benchmark_version=JAVA_VERSION,
        repo_url=JAVA_REPO,
        provenance_source="owasp-benchmark",
    )


def collect_benchmark_python(root: Path, commit: str | None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Collect the Python OWASP Benchmark using expectedresults-0.1.csv."""
    return _collect_suite(
        root=root,
        commit=commit,
        language="python",
        extension=".py",
        results_name=PYTHON_RESULTS_NAME,
        test_dir=PYTHON_TEST_DIR,
        project_id=PYTHON_PROJECT_ID,
        license_id=PYTHON_LICENSE,
        benchmark_version=PYTHON_VERSION,
        repo_url=PYTHON_REPO,
        provenance_source="owasp-benchmark-python",
    )


def _collect_suite(
    *,
    root: Path,
    commit: str | None,
    language: str,
    extension: str,
    results_name: str,
    test_dir: Path,
    project_id: str,
    license_id: str,
    benchmark_version: str,
    repo_url: str,
    provenance_source: str,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    csv_path = root / results_name
    if not csv_path.is_file():
        raise FileNotFoundError(f"OWASP expected results were not found at {csv_path}")
    test_root = root / test_dir
    if not test_root.is_dir():
        raise FileNotFoundError(f"OWASP test code directory was not found at {test_root}")

    records: list[dict[str, Any]] = []
    missing_files: list[str] = []
    unsupported = 0
    supported = 0
    for row in parse_expected_results(csv_path):
        cwe_id = f"CWE-{int(row['cwe_number'])}" if row["cwe_number"].isdigit() else row["cwe_number"]
        source_path = test_root / f"{row['test_name']}{extension}"
        if not source_path.is_file():
            missing_files.append(row["test_name"])
            continue
        source = source_path.read_text(encoding="utf-8", errors="replace")
        real = row["real_vulnerability"]
        if real not in {"true", "false"}:
            label = None
            eligible = False
            status = "unverified"
        else:
            label = 1 if real == "true" else 0
            eligible = cwe_id in CWE_NAMES
            status = "benchmark_label" if eligible else "unsupported_cwe"
        if cwe_id not in CWE_NAMES:
            unsupported += 1
            records.append(
                _unsupported_record(
                    row,
                    cwe_id,
                    source,
                    source_path,
                    commit,
                    label,
                    language=language,
                    project_id=project_id,
                    license_id=license_id,
                    provenance_source=provenance_source,
                    results_name=results_name,
                    benchmark_version=benchmark_version,
                )
            )
            continue
        supported += 1
        explanation = (
            f"OWASP Benchmark {language} v{benchmark_version} lists {row['test_name']} in {results_name} "
            f"as category {row['category']}, CWE {row['cwe_number']}, real vulnerability {real}. "
            "This label is the benchmark expected result, not a production incident and not a new manual audit."
        )
        records.append(
            make_record(
                sample_id=f"owasp-{language}-{row['test_name']}",
                language=language,
                cwe_id=cwe_id,
                label=label,
                source_code=source,
                explanation=explanation,
                remediation=(
                    REMEDIATION[cwe_id]
                    + " This sentence is category guidance; the benchmark file was not rewritten into a patch."
                ),
                provenance_source=provenance_source,
                source_reference=(
                    f"{repo_url}/blob/{commit or 'master'}/{test_dir.as_posix()}/{row['test_name']}{extension}"
                ),
                validation_status=status,
                validation_method=results_name,
                project_id=project_id,
                group_id=project_id,
                supervision_eligible=eligible and label in (0, 1),
                extra_provenance={
                    "license": license_id,
                    "commit": commit,
                    "benchmark_category": row["category"],
                    "benchmark_version": benchmark_version,
                    "benchmark_suite": provenance_source,
                    "label_scope": "file",
                    "family_id": f"{provenance_source}:{row['test_name']}",
                    "real_world": False,
                    "redistribution": f"{license_id} applies to this source and to derivatives that include it.",
                },
            )
        )
    summary = {
        "supported_records": supported,
        "unsupported_cwe_records": unsupported,
        "missing_files": missing_files[:50],
        "missing_file_count": len(missing_files),
        "parsed_rows": supported + unsupported + len(missing_files),
        "language": language,
        "benchmark_version": benchmark_version,
        "license": license_id,
    }
    return records, summary


def _unsupported_record(
    row: dict[str, str],
    cwe_id: str,
    source: str,
    source_path: Path,
    commit: str | None,
    label: int | None,
    *,
    language: str,
    project_id: str,
    license_id: str,
    provenance_source: str,
    results_name: str,
    benchmark_version: str,
) -> dict[str, Any]:
    """Preserve a benchmark row whose CWE is outside the v1 taxonomy."""
    return {
        "sample_id": f"owasp-{language}-{row['test_name']}",
        "language": language,
        "cwe_id": cwe_id,
        "vulnerability_type": row["category"],
        "label": label,
        "source_code": source if source.endswith("\n") else source + "\n",
        "code_location": {
            "start_line": 1,
            "end_line": source.count("\n") + (0 if source.endswith("\n") else 1),
        },
        "explanation": (
            f"OWASP Benchmark {language} v{benchmark_version} category {row['category']} uses {cwe_id}, which is outside "
            "the WebSec-Dataset v1.0 CWE list. The row is preserved and excluded from supervised training."
        ),
        "remediation": "Not mapped. Do not relabel this CWE into a different weakness.",
        "provenance": {
            "source": provenance_source,
            "source_reference": str(source_path.as_posix()),
            "project_id": project_id,
            "group_id": project_id,
            "license": license_id,
            "commit": commit,
            "real_world": False,
            "benchmark_category": row["category"],
        },
        "validation": {"status": "unsupported_cwe", "method": results_name},
        "supervision_eligible": False,
        "synthetic": False,
    }
