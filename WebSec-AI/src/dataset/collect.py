"""Parse downloaded sources into raw JSONL records."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from src.config import load_config
from src.dataset.download import download_all
from src.dataset.source_manifest import write_source_manifest
from src.dataset.sources.badass import collect_badass
from src.dataset.sources.nist_sard import collect_additional_labeled_cases, collect_juliet_zip, collect_sard_api
from src.dataset.sources.owasp_benchmark import collect_benchmark, collect_benchmark_python
from src.dataset.sources.semgrep_rules import collect_rules
from src.dataset.sources.zenodo_mlvd import collect_zenodo_mlvd
from src.io_utils import iter_jsonl, write_jsonl
from src.logging_utils import get_logger
from src.paths import DATA_DIR, EXTERNAL_DIR, RAW_DIR, ensure_dirs

LOGGER = get_logger("websec.collect")


def collect_all(config: dict | None = None, download_first: bool = True) -> dict:
    ensure_dirs()
    config = config or load_config()
    manifest = download_all(config) if download_first else []
    written = []

    owasp_dir = EXTERNAL_DIR / "owasp-benchmark"
    owasp_commit = _commit_from_manifest(manifest, "owasp-benchmark")
    written.append(_run("owasp-benchmark", lambda: _collect_owasp(owasp_dir, owasp_commit)))

    owasp_py_dir = EXTERNAL_DIR / "owasp-benchmark-python"
    owasp_py_commit = _commit_from_manifest(manifest, "owasp-benchmark-python")
    if not owasp_py_commit and (owasp_py_dir / ".git").is_dir():
        from src.dataset.sources.common import git_head

        owasp_py_commit = git_head(owasp_py_dir)
    written.append(_run("owasp-benchmark-python", lambda: _collect_owasp_python(owasp_py_dir, owasp_py_commit)))

    juliet_zip = EXTERNAL_DIR / "juliet-java-1.3.zip"
    cap = int(config["sources"]["nist_sard"].get("juliet_max_files_per_cwe", 25))
    written.append(_run("nist-sard-juliet", lambda: _collect_juliet(juliet_zip, cap)))

    sard_dir = EXTERNAL_DIR / "sard-cases"
    written.append(_run("nist-sard-api", lambda: _collect_sard(config["sources"]["nist_sard"], sard_dir)))
    written.append(
        _run(
            "nist-sard-api-expand",
            lambda: collect_additional_labeled_cases(
                config["sources"]["nist_sard"],
                sard_dir,
                RAW_DIR / "nist-sard-api" / "samples.jsonl",
            ),
        )
    )

    badass_dir = EXTERNAL_DIR / "badass"
    badass_commit = _commit_from_manifest(manifest, "badass")
    if not badass_commit and (badass_dir / ".git").is_dir():
        from src.dataset.sources.common import git_head

        badass_commit = git_head(badass_dir)
    written.append(_run("badass", lambda: _collect_badass(badass_dir, badass_commit)))

    zenodo_cfg = config["sources"].get("zenodo_mlvd") or {}
    if zenodo_cfg.get("enabled", True):
        written.append(
            _run(
                "zenodo-mlvd",
                lambda: _collect_zenodo(
                    int(zenodo_cfg.get("max_pairs_per_lang_cwe", 40)),
                ),
            )
        )

    semgrep_dir = EXTERNAL_DIR / "semgrep-rules"
    semgrep_cfg = config["sources"]["semgrep_rules"]
    semgrep_commit = _commit_from_manifest(manifest, "semgrep-rules")
    written.append(
        _run(
            "semgrep-rules",
            lambda: _collect_semgrep(
                semgrep_dir,
                semgrep_commit,
                bool(semgrep_cfg.get("include_in_supervised_split", False)),
                int(semgrep_cfg.get("max_samples", 300)),
            ),
        )
    )
    summary = {"collectors": written, "record_count": sum(item.get("records", 0) for item in written)}
    if manifest:
        for item in manifest:
            match = next((row for row in written if row["name"] == item.get("name")), None)
            if match:
                item["records_written"] = match.get("records", 0)
                if match.get("error") and item.get("status") == "ok":
                    item["status"] = "partial"
                    item["collect_error"] = match["error"]
        write_source_manifest(manifest)
    (DATA_DIR / "collect_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    LOGGER.info("Collection wrote %s raw records", summary["record_count"])
    return summary


def _collect_owasp(root: Path, commit: str | None) -> dict:
    records, summary = collect_benchmark(root, commit)
    path = RAW_DIR / "owasp-benchmark" / "samples.jsonl"
    write_jsonl(path, records)
    summary.update({"name": "owasp-benchmark", "records": len(records), "path": str(path), "status": "ok"})
    return summary


def _collect_owasp_python(root: Path, commit: str | None) -> dict:
    records, summary = collect_benchmark_python(root, commit)
    path = RAW_DIR / "owasp-benchmark-python" / "samples.jsonl"
    write_jsonl(path, records)
    summary.update(
        {
            "name": "owasp-benchmark-python",
            "records": len(records),
            "path": str(path),
            "status": "ok",
        }
    )
    return summary


def _collect_zenodo(max_pairs_per_lang_cwe: int) -> dict:
    records, summary = collect_zenodo_mlvd(max_pairs_per_lang_cwe=max_pairs_per_lang_cwe)
    summary.update({"name": "zenodo-mlvd", "records": len(records), "status": summary.get("status", "ok")})
    return summary

def _collect_juliet(zip_path: Path, cap: int) -> dict:
    records, summary = collect_juliet_zip(zip_path, cap)
    path = RAW_DIR / "nist-sard-juliet" / "samples.jsonl"
    write_jsonl(path, records)
    summary.update({"name": "nist-sard-juliet", "path": str(path), "status": "ok"})
    return summary


def _collect_sard(config: dict, destination: Path) -> dict:
    path = RAW_DIR / "nist-sard-api" / "samples.jsonl"
    existing = [record for _, record, error in iter_jsonl(path) if record and not error] if path.is_file() else []
    known = {
        str(record.get("provenance", {}).get("sard_identifier"))
        for record in existing
        if record.get("provenance", {}).get("sard_identifier")
    }
    records, summary = collect_sard_api(config, destination, skip_identifiers=known)
    merged = existing + records
    write_jsonl(path, merged)
    summary.update(
        {
            "name": "nist-sard-api",
            "path": str(path),
            "status": "ok",
            "records": len(merged),
            "existing_kept": len(existing),
            "newly_downloaded": len(records),
        }
    )
    return summary


def _collect_badass(root: Path, commit: str | None) -> dict:
    records, summary = collect_badass(root, commit)
    path = RAW_DIR / "badass" / "samples.jsonl"
    write_jsonl(path, records)
    summary.update({"name": "badass", "path": str(path), "status": "ok", "records": len(records)})
    return summary


def _collect_semgrep(root: Path, commit: str | None, include: bool, limit: int) -> dict:
    records, summary = collect_rules(root, commit, include, limit)
    path = RAW_DIR / "semgrep-rules" / "samples.jsonl"
    write_jsonl(path, records)
    summary.update({"name": "semgrep-rules", "path": str(path), "status": "ok"})
    return summary


def _run(name: str, function) -> dict:
    try:
        LOGGER.info("Collecting %s", name)
        return function()
    except Exception as exc:
        LOGGER.exception("Collector %s failed", name)
        return {"name": name, "status": "failed", "records": 0, "error": str(exc)}


def _commit_from_manifest(manifest: list[dict], name: str) -> str | None:
    for item in manifest:
        if item.get("name") == name:
            return item.get("commit")
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description="Collect raw WebSec-Dataset records from downloaded sources.")
    parser.add_argument("--skip-download", action="store_true")
    parser.add_argument("--config", default=None)
    parser.add_argument("--live-probe", action="store_true")
    parser.add_argument("--expand-sard-only", action="store_true", help="Append additional labeled SARD cases without rebuilding other sources.")
    args = parser.parse_args()
    if args.config and Path(args.config).name == "collection.yaml":
        from src.dataset.sources.registry import run_configured_collection

        summary = run_configured_collection(Path(args.config), live_probe=args.live_probe)
        print(json.dumps({"imported_records": summary["imported_records"], "results": [item["name"] + ":" + item["status"] for item in summary["results"]]}, indent=2))
        return
    config = load_config(Path(args.config) if args.config else None)
    if args.expand_sard_only:
        ensure_dirs()
        summary = collect_additional_labeled_cases(
            config["sources"]["nist_sard"],
            EXTERNAL_DIR / "sard-cases",
            RAW_DIR / "nist-sard-api" / "samples.jsonl",
        )
        print(json.dumps(summary, indent=2))
        return
    summary = collect_all(config, download_first=not args.skip_download)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
