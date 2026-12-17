"""Download public research sources. A failed source is recorded and does not stop the others."""

from __future__ import annotations

import argparse
import json

from src.config import load_config
from src.dataset.source_manifest import write_source_manifest
from src.dataset.sources.codenet import inspect_checkout
from src.dataset.sources.common import git_clone, git_head, read_license_excerpt
from src.dataset.sources.snyk import check_repository
from src.logging_utils import get_logger
from src.net import DownloadError, download_file
from src.paths import EXTERNAL_DIR, ensure_dirs

LOGGER = get_logger("websec.download")


def download_all(config: dict | None = None) -> list[dict]:
    ensure_dirs()
    config = config or load_config()
    sources = config["sources"]
    results: list[dict] = []
    results.append(_download_owasp(sources["owasp_benchmark"]))
    results.append(_download_owasp_python(sources.get("owasp_benchmark_python") or {}))
    results.append(_download_juliet(sources["nist_sard"]))
    results.append(_download_badass(sources.get("badass") or {}))
    results.append(_download_semgrep(sources["semgrep_rules"]))
    results.append(_download_snyk(sources["snyk"]))
    results.append(_download_codenet(sources["project_codenet"]))
    results.append(_download_zenodo_mlvd(sources.get("zenodo_mlvd") or {}))
    results.append(_inspect_cvefixes(sources.get("cvefixes") or {}))
    write_source_manifest(results)
    failures = [item["name"] for item in results if item["status"] == "failed"]
    LOGGER.info("Download finished. Failures: %s", failures or "none")
    return results


def _rel(path) -> str:
    from src.paths import ROOT

    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except Exception:
        return str(path).replace("\\", "/")


def _download_owasp(config: dict) -> dict:
    name = "owasp-benchmark"
    destination = EXTERNAL_DIR / "owasp-benchmark"
    if not config.get("enabled", True):
        return {"name": name, "status": "skipped"}
    try:
        commit = git_clone(
            config["url"],
            destination,
            [
                "src/main/java/org/owasp/benchmark/testcode",
                "expectedresults-1.2.csv",
                "LICENSE",
                "README.md",
            ],
        )
        return {
            "name": name,
            "status": "ok",
            "url": config["url"],
            "path": _rel(destination),
            "commit": commit,
            "license": config.get("license"),
            "license_excerpt": read_license_excerpt(destination),
        }
    except Exception as exc:
        LOGGER.exception("OWASP Benchmark download failed")
        return {"name": name, "status": "failed", "url": config.get("url"), "error": str(exc)}


def _download_owasp_python(config: dict) -> dict:
    name = "owasp-benchmark-python"
    destination = EXTERNAL_DIR / "owasp-benchmark-python"
    if not config.get("enabled", True):
        return {"name": name, "status": "skipped"}
    url = config.get("url") or "https://github.com/OWASP-Benchmark/BenchmarkPython.git"
    try:
        commit = git_clone(
            url,
            destination,
            [
                "testcode",
                "expectedresults-0.1.csv",
                "LICENSE",
                "README.md",
            ],
        )
        return {
            "name": name,
            "status": "ok",
            "url": url,
            "path": _rel(destination),
            "commit": commit,
            "license": config.get("license", "GPL-3.0"),
            "license_excerpt": read_license_excerpt(destination),
            "note": "Benchmark expected results are not production vulnerability incidents.",
        }
    except Exception as exc:
        LOGGER.exception("OWASP Benchmark Python download failed")
        return {"name": name, "status": "failed", "url": url, "error": str(exc)}


def _download_zenodo_mlvd(config: dict) -> dict:
    name = "zenodo-mlvd"
    if not config.get("enabled", True):
        return {"name": name, "status": "skipped"}
    try:
        from src.dataset.sources.zenodo_mlvd import download_language_csvs

        summary = download_language_csvs(force=bool(config.get("force", False)))
        return {
            "name": name,
            "status": summary.get("status", "ok"),
            "url": "https://zenodo.org/records/13870382",
            "doi": summary.get("doi"),
            "path": "data/external/zenodo-mlvd",
            "license": summary.get("license"),
            "version": summary.get("version"),
            "files": summary.get("files"),
            "errors": summary.get("errors") or None,
            "note": "Function-level vulnerable/patch pairs. Imported as partially_verified, not main-train supervised.",
        }
    except Exception as exc:
        LOGGER.exception("Zenodo MLVD download failed")
        return {
            "name": name,
            "status": "failed",
            "url": "https://zenodo.org/records/13870382",
            "error": str(exc),
        }


def _inspect_cvefixes(config: dict) -> dict:
    """Record CVEfixes availability without downloading the 12.7 GB SQL dump."""
    name = "cvefixes"
    if not config.get("enabled", True):
        return {"name": name, "status": "skipped"}
    repo = config.get("url") or "https://github.com/secureIT-project/CVEfixes"
    zenodo = config.get("zenodo_url") or "https://zenodo.org/records/13118970"
    return {
        "name": name,
        "status": "blocked_size",
        "url": repo,
        "zenodo_url": zenodo,
        "path": None,
        "records": 0,
        "license": "See CVEfixes LICENSE.txt on Zenodo (dataset redistributes third-party project licenses).",
        "error": (
            "CVEfixes v1.0.8 SQL dump is approximately 12.7 GB compressed. "
            "This pipeline does not download multi-gigabyte corpora. "
            "Schema and provenance were inspected from the public repository and Zenodo record; "
            "no method-level rows were imported."
        ),
        "inspection": {
            "languages_of_interest": ["Java", "PHP", "Python", "JavaScript"],
            "granularity": ["commit", "file_change", "method_change"],
            "tables": [
                "cve",
                "fixes",
                "commits",
                "file_change",
                "method_change",
                "cwe",
                "cwe_classification",
                "repository",
            ],
            "record_inspection": "not_performed",
            "imported_records": 0,
        },
    }

def _download_juliet(config: dict) -> dict:
    name = "nist-sard-juliet-java"
    destination = EXTERNAL_DIR / "juliet-java-1.3.zip"
    if not config.get("enabled", True):
        return {"name": name, "status": "skipped"}
    try:
        if not destination.is_file() or destination.stat().st_size < 1_000_000:
            LOGGER.info("Downloading Juliet Java 1.3")
            download_file(config["juliet_java_url"], destination, timeout=180)
        return {
            "name": name,
            "status": "ok",
            "url": config["juliet_java_url"],
            "path": str(destination),
            "bytes": destination.stat().st_size,
            "license": "Public domain in the United States; CC0 1.0 where NIST claims foreign rights.",
            "note": "Juliet is a synthetic test suite. Individual SARD API cases are downloaded later by the collect command.",
        }
    except (DownloadError, OSError) as exc:
        LOGGER.exception("Juliet download failed")
        return {"name": name, "status": "failed", "url": config.get("juliet_java_url"), "error": str(exc)}


def _download_badass(config: dict) -> dict:
    name = "badass"
    destination = EXTERNAL_DIR / "badass"
    if not config.get("enabled", True):
        return {"name": name, "status": "skipped"}
    try:
        commit = git_clone(
            config["url"],
            destination,
            [
                "catalog/cases.json",
                "LICENSE",
                "README.md",
                "labs/python",
                "labs/node",
                "labs/php",
                "labs/cgi",
                "labs/rest-api",
            ],
        )
        return {
            "name": name,
            "status": "ok",
            "url": config["url"],
            "path": str(destination),
            "commit": commit,
            "license": config.get("license", "MIT"),
            "license_excerpt": read_license_excerpt(destination),
            "note": "Benchmark vulnerable/fixed pairs. Not counted as authored WebSec synthetic records.",
        }
    except Exception as exc:
        LOGGER.exception("BADASS download failed")
        return {"name": name, "status": "failed", "url": config.get("url"), "error": str(exc)}


def _download_semgrep(config: dict) -> dict:
    name = "semgrep-rules"
    destination = EXTERNAL_DIR / "semgrep-rules"
    if not config.get("enabled", True):
        return {"name": name, "status": "skipped"}
    try:
        commit = git_clone(config["url"], destination)
        return {
            "name": name,
            "status": "ok",
            "url": config["url"],
            "path": str(destination),
            "commit": commit,
            "license": config.get("license"),
            "license_excerpt": read_license_excerpt(destination),
            "note": "Checked out for internal research parsing. Rule tests are not treated as supervised ground truth.",
        }
    except Exception as exc:
        LOGGER.exception("Semgrep rules download failed")
        return {"name": name, "status": "failed", "url": config.get("url"), "error": str(exc)}


def _download_snyk(config: dict) -> dict:
    name = "snyk-vuln-code-db"
    if not config.get("enabled", True):
        return {"name": name, "status": "skipped"}
    try:
        result = check_repository(config.get("repository", "snyk/vuln-code-db"))
        result["name"] = name
        if result.get("status") != "ok":
            LOGGER.error("Snyk source unavailable: %s", result.get("reason"))
        return result
    except Exception as exc:
        LOGGER.exception("Snyk source check failed")
        return {"name": name, "status": "failed", "error": str(exc)}


def _download_codenet(config: dict) -> dict:
    name = "project-codenet"
    destination = EXTERNAL_DIR / "project-codenet"
    if not config.get("enabled", True):
        return {"name": name, "status": "skipped"}
    if config.get("download_full_dataset"):
        return {
            "name": name,
            "status": "failed",
            "error": "Refusing to download the full CodeNet archive from this command. It has no vulnerability labels.",
        }
    try:
        commit = git_clone(config["url"], destination)
        inspection = inspect_checkout(destination, commit)
        inspection["name"] = name
        inspection["url"] = config["url"]
        inspection["path"] = str(destination)
        inspection["archive_url_not_downloaded"] = config.get("dataset_archive_url")
        return inspection
    except Exception as exc:
        LOGGER.exception("Project CodeNet metadata clone failed")
        return {"name": name, "status": "failed", "url": config.get("url"), "error": str(exc), "records": 0}


def main() -> None:
    parser = argparse.ArgumentParser(description="Download public sources for WebSec-Dataset.")
    parser.add_argument("--config", default=None)
    args = parser.parse_args()
    from pathlib import Path

    config = load_config(Path(args.config) if args.config else None)
    results = download_all(config)
    print(json.dumps([{key: item.get(key) for key in ("name", "status", "error", "records")} for item in results], indent=2))


if __name__ == "__main__":
    main()
