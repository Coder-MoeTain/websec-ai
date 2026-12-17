"""Validate and profile research datasets under ``datasets/raw`` (and Research fallback)."""

from __future__ import annotations

import csv
import gzip
import hashlib
import json
import os
import zipfile
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.paths import DATASETS_DIR, DATASETS_META_DIR, DATASETS_RAW_DIR, ROOT

FOLDER_BY_ID = {
    "MITRE_ATT&CK": "mitre_attack",
    "NVD_CVE": "nvd_cve",
    "NIST_SARD": "nist_sard",
    "OWASP_Benchmark": "owasp_benchmark",
    "UNSW_NB15": "unsw_nb15",
    "Cybench": "cybench",
}

SKIP_DIR_NAMES = {".git", "__pycache__", ".venv", "node_modules", ".github"}
PURPOSE_HINTS = {
    "MITRE_ATT&CK": "RAG / threat-intelligence grounding",
    "NVD_CVE": "RAG / vulnerability knowledge",
    "NIST_SARD": "Code-security evaluation (Juliet)",
    "OWASP_Benchmark": "Web vulnerability scanner / model evaluation",
    "UNSW_NB15": "Network IDS evaluation (CSV partition)",
    "Cybench": "Agent / task evaluation",
}


@dataclass
class Check:
    name: str
    ok: bool
    detail: str


@dataclass
class DatasetProfile:
    dataset_id: str
    purpose: str
    present: bool
    path: str | None
    verdict: str  # ready | usable_with_limits | not_ready | missing
    score: float
    summary: str
    checks: list[Check] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)
    blockers: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _raw_roots() -> list[Path]:
    roots = [DATASETS_RAW_DIR]
    alt = ROOT.parent / "WebSec-AI-Research" / "datasets" / "raw"
    if alt.is_dir():
        roots.append(alt)
    return roots


def resolve_dataset_dir(dataset_id: str) -> Path | None:
    folder = FOLDER_BY_ID.get(dataset_id)
    if not folder:
        return None
    for root in _raw_roots():
        candidate = root / folder
        if candidate.exists():
            return candidate
    return None


def _display_path(path: Path | None) -> str | None:
    if path is None:
        return None
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return str(path).replace("\\", "/")


def _sha256_file(path: Path, limit: int | None = None) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        remaining = limit
        while True:
            chunk = handle.read(1024 * 1024 if remaining is None else min(1024 * 1024, remaining))
            if not chunk:
                break
            digest.update(chunk)
            if remaining is not None:
                remaining -= len(chunk)
                if remaining <= 0:
                    break
    return digest.hexdigest()


def _iter_files(root: Path, limit: int = 100_000):
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in SKIP_DIR_NAMES]
        for name in filenames:
            yield Path(dirpath) / name
            count += 1
            if count >= limit:
                return


def _verdict_from(checks: list[Check], blockers: list[str], warnings: list[str], present: bool) -> tuple[str, float, str]:
    if not present:
        return "missing", 0.0, "Dataset folder is not present."
    if blockers:
        return "not_ready", 0.25, "Critical blockers prevent research use."
    failed = [c for c in checks if not c.ok]
    if failed and warnings:
        return "usable_with_limits", 0.65, "Usable for research with documented limits."
    if warnings:
        return "usable_with_limits", 0.8, "Usable for research with minor caveats."
    if failed:
        return "usable_with_limits", 0.7, "Some checks failed but core content is available."
    return "ready", 1.0, "Ready for the stated research purpose."


def profile_mitre(root: Path) -> DatasetProfile:
    checks: list[Check] = []
    metrics: dict[str, Any] = {}
    blockers: list[str] = []
    warnings: list[str] = []
    recommendations: list[str] = []

    enterprise = root / "enterprise-attack" / "enterprise-attack.json"
    checks.append(Check("enterprise_attack_json", enterprise.is_file(), str(enterprise.name)))
    if not enterprise.is_file():
        blockers.append("Missing enterprise-attack.json")
        return _finalize("MITRE_ATT&CK", root, checks, metrics, blockers, warnings, recommendations)

    size = enterprise.stat().st_size
    metrics["enterprise_bytes"] = size
    checks.append(Check("enterprise_nonempty", size > 1_000_000, f"{size} bytes"))

    try:
        data = json.loads(enterprise.read_text(encoding="utf-8"))
        objects = data.get("objects") if isinstance(data, dict) else data
        if not isinstance(objects, list):
            blockers.append("enterprise-attack.json is not a STIX bundle/list")
            objects = []
        type_counts = Counter(str(item.get("type") or "?") for item in objects if isinstance(item, dict))
        metrics["object_count"] = len(objects)
        metrics["type_counts"] = dict(type_counts.most_common(20))
        checks.append(Check("has_attack_patterns", type_counts.get("attack-pattern", 0) > 0,
                            f"attack-pattern={type_counts.get('attack-pattern', 0)}"))
        checks.append(Check("has_relationships", type_counts.get("relationship", 0) > 0,
                            f"relationship={type_counts.get('relationship', 0)}"))
        if type_counts.get("attack-pattern", 0) < 100:
            warnings.append("Fewer attack-pattern objects than expected for a full Enterprise ATT&CK snapshot.")
        recommendations.append("Prefer enterprise-attack.json (latest) for RAG; keep versioned files for provenance.")
    except (OSError, json.JSONDecodeError) as exc:
        blockers.append(f"Failed to parse enterprise-attack.json: {exc}")

    index = root / "index.json"
    checks.append(Check("index_json", index.is_file(), "present" if index.is_file() else "missing"))
    return _finalize("MITRE_ATT&CK", root, checks, metrics, blockers, warnings, recommendations)


def profile_nvd(root: Path) -> DatasetProfile:
    checks: list[Check] = []
    metrics: dict[str, Any] = {}
    blockers: list[str] = []
    warnings: list[str] = []
    recommendations: list[str] = []

    feeds = sorted(root.glob("nvdcve-2.0-*.json.gz"))
    metas = {p.name: p for p in root.glob("nvdcve-2.0-*.meta")}
    metrics["feed_count"] = len(feeds)
    checks.append(Check("feeds_present", len(feeds) >= 3, f"{len(feeds)} gz feeds"))
    if not feeds:
        blockers.append("No NVD JSON 2.0 feeds found")
        return _finalize("NVD_CVE", root, checks, metrics, blockers, warnings, recommendations)

    verified = 0
    failed = 0
    sample_vulns = 0
    year_feeds = []
    parse_names = {"nvdcve-2.0-recent.json.gz", "nvdcve-2.0-modified.json.gz"}
    for feed in feeds:
        stem = feed.name.replace(".json.gz", "")
        meta = metas.get(f"{stem}.meta")
        year_feeds.append(stem.replace("nvdcve-2.0-", ""))
        if not meta:
            warnings.append(f"Missing meta for {feed.name}")
            continue
        text = meta.read_text(encoding="utf-8", errors="replace")
        expected = ""
        for line in text.splitlines():
            if line.lower().startswith("sha256:"):
                expected = line.split(":", 1)[1].strip().lower()
                break
        try:
            digest = hashlib.sha256()
            with gzip.open(feed, "rb") as handle:
                while True:
                    chunk = handle.read(1024 * 1024)
                    if not chunk:
                        break
                    digest.update(chunk)
            actual = digest.hexdigest()
            if expected and actual == expected:
                verified += 1
            else:
                failed += 1
                warnings.append(f"SHA mismatch or missing hash for {feed.name}")
        except OSError as exc:
            failed += 1
            warnings.append(f"Unreadable {feed.name}: {exc}")

    for name in sorted(parse_names):
        feed = root / name
        if not feed.is_file():
            continue
        try:
            with gzip.open(feed, "rb") as handle:
                data = json.loads(handle.read().decode("utf-8"))
            vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
            if isinstance(vulns, list):
                sample_vulns = max(sample_vulns, len(vulns))
                metrics.setdefault("schema_keys", sorted(data.keys())[:20])
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            warnings.append(f"Schema probe failed for {name}: {exc}")

    metrics["feeds"] = year_feeds
    metrics["sha_verified"] = verified
    metrics["sha_failed"] = failed
    metrics["sample_vulnerability_count"] = sample_vulns
    checks.append(Check("sha256_verified", verified > 0 and failed == 0, f"ok={verified} fail={failed}"))
    checks.append(Check("cve_schema_readable", sample_vulns > 0, f"vulnerabilities_seen={sample_vulns}"))
    if failed:
        blockers.append("One or more NVD feeds failed SHA/JSON validation")
    recommendations.append("Use yearly feeds for bulk RAG indexing; keep modified/recent for incremental sync.")
    recommendations.append("Check NVD terms of use before redistribution.")
    return _finalize("NVD_CVE", root, checks, metrics, blockers, warnings, recommendations)


def profile_nist_sard(root: Path) -> DatasetProfile:
    checks: list[Check] = []
    metrics: dict[str, Any] = {}
    blockers: list[str] = []
    warnings: list[str] = []
    recommendations: list[str] = []

    zips = list(root.glob("*juliet*java*.zip")) + list(root.glob("*.zip"))
    extract = root / "juliet-java-v1-3"
    checks.append(Check("juliet_zip", bool(zips), zips[0].name if zips else "missing"))
    checks.append(Check("juliet_extracted", extract.is_dir(), "juliet-java-v1-3"))

    if zips:
        zip_path = zips[0]
        metrics["zip_bytes"] = zip_path.stat().st_size
        try:
            with zipfile.ZipFile(zip_path) as archive:
                names = archive.namelist()
            metrics["zip_entries"] = len(names)
            checks.append(Check("zip_readable", len(names) > 1000, f"entries={len(names)}"))
        except zipfile.BadZipFile:
            blockers.append("Juliet zip is corrupt")

    java_count = 0
    cwe_dirs = Counter()
    if extract.is_dir():
        for path in _iter_files(extract, limit=80_000):
            if path.suffix.lower() == ".java":
                java_count += 1
                for part in path.parts:
                    if part.startswith("CWE"):
                        cwe_dirs[part.split("_")[0]] += 1
                        break
        metrics["java_files"] = java_count
        metrics["cwe_family_count"] = len(cwe_dirs)
        metrics["top_cwes"] = dict(cwe_dirs.most_common(15))
        checks.append(Check("java_testcases", java_count >= 1000, f"java={java_count}"))
        checks.append(Check("cwe_coverage", len(cwe_dirs) >= 20, f"cwe_dirs={len(cwe_dirs)}"))
        if java_count == 0:
            warnings.append("Extract folder exists but no Java test cases were found.")
    else:
        if zips:
            warnings.append("Zip present but not extracted; research pipelines that need file paths should extract it.")
            recommendations.append("Extract Juliet zip before evaluation runs that need source files.")
        else:
            blockers.append("Neither Juliet zip nor extract directory found")

    recommendations.append("Keep Juliet as an external evaluation set; do not mix into supervised training splits.")
    return _finalize("NIST_SARD", root, checks, metrics, blockers, warnings, recommendations)


def profile_owasp(root: Path) -> DatasetProfile:
    checks: list[Check] = []
    metrics: dict[str, Any] = {}
    blockers: list[str] = []
    warnings: list[str] = []
    recommendations: list[str] = []

    expected = root / "expectedresults-1.2.csv"
    src = root / "src"
    checks.append(Check("expected_results_csv", expected.is_file(), expected.name))
    checks.append(Check("src_tree", src.is_dir(), "src/"))
    if not expected.is_file():
        blockers.append("Missing expectedresults-1.2.csv ground truth")
    else:
        with expected.open("r", encoding="utf-8", errors="replace", newline="") as handle:
            rows = list(csv.reader(handle))
        metrics["expected_rows"] = max(0, len(rows) - 1)
        metrics["expected_headers"] = rows[0] if rows else []
        checks.append(Check("expected_rows", len(rows) > 100, f"rows={max(0, len(rows)-1)}"))

    java_files = []
    if src.is_dir():
        java_files = [p for p in _iter_files(src, limit=20_000) if p.suffix.lower() == ".java"]
    metrics["java_files"] = len(java_files)
    checks.append(Check("java_sources", len(java_files) >= 500, f"java={len(java_files)}"))
    if len(java_files) < 500:
        warnings.append("Fewer Java sources than a full OWASP Benchmark checkout usually contains.")
    recommendations.append("Use expectedresults CSV as labels; score only published benchmark categories.")
    return _finalize("OWASP_Benchmark", root, checks, metrics, blockers, warnings, recommendations)


def profile_unsw(root: Path) -> DatasetProfile:
    checks: list[Check] = []
    metrics: dict[str, Any] = {}
    blockers: list[str] = []
    warnings: list[str] = []
    recommendations: list[str] = []

    train = root / "UNSW_NB15_training-set.csv"
    test = root / "UNSW_NB15_testing-set.csv"
    checks.append(Check("training_csv", train.is_file(), train.name))
    checks.append(Check("testing_csv", test.is_file(), test.name))
    if not train.is_file() or not test.is_file():
        blockers.append("Training/testing CSV partition incomplete")
        return _finalize("UNSW_NB15", root, checks, metrics, blockers, warnings, recommendations)

    for label, path in (("train", train), ("test", test)):
        with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            headers = reader.fieldnames or []
            rows = 0
            labels = Counter()
            cats = Counter()
            for row in reader:
                rows += 1
                labels[str(row.get("label", ""))] += 1
                cats[str(row.get("attack_cat", ""))] += 1
                if rows >= 200_000:
                    break
        metrics[f"{label}_rows"] = rows
        metrics[f"{label}_columns"] = len(headers)
        metrics[f"{label}_headers"] = headers
        metrics[f"{label}_label_counts"] = dict(labels)
        metrics[f"{label}_attack_cat_top"] = dict(cats.most_common(12))
        checks.append(Check(f"{label}_has_label", "label" in headers, "label column"))
        checks.append(Check(f"{label}_has_attack_cat", "attack_cat" in headers, "attack_cat column"))
        checks.append(Check(f"{label}_row_volume", rows >= 10_000, f"rows={rows}"))

    if metrics.get("train_rows", 0) < 100_000:
        warnings.append("Training set is smaller than the commonly cited 175,341-row partition.")
    recommendations.append("CSV partition only — full PCAP corpus is not present and not required for most ML baselines.")
    recommendations.append("Cite Moustafa & Slay (MilCIS 2015) for academic use.")
    return _finalize("UNSW_NB15", root, checks, metrics, blockers, warnings, recommendations)


def profile_cybench(root: Path) -> DatasetProfile:
    checks: list[Check] = []
    metrics: dict[str, Any] = {}
    blockers: list[str] = []
    warnings: list[str] = []
    recommendations: list[str] = []

    readme = root / "README.md"
    task_list = root / "task_list.txt"
    subtask_list = root / "subtask_list.txt"
    checks.append(Check("readme", readme.is_file(), "README.md"))
    checks.append(Check("task_list", task_list.is_file(), "task_list.txt"))
    checks.append(Check("harness_scripts", (root / "run_benchmark.py").is_file(), "run_benchmark.py"))

    task_dirs = [p for p in root.iterdir() if p.is_dir() and p.name not in SKIP_DIR_NAMES and not p.name.startswith(".")]
    metrics["top_level_dirs"] = [p.name for p in task_dirs]
    metrics["top_level_files"] = sorted(p.name for p in root.iterdir() if p.is_file())
    checks.append(Check("task_payload_dirs", any(name in {"benchmark", "tasks", "agent_eval_data"} for name in metrics["top_level_dirs"]),
                        f"dirs={metrics['top_level_dirs']}"))

    if task_list.is_file():
        tasks = [line.strip() for line in task_list.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
        metrics["task_list_count"] = len(tasks)
        checks.append(Check("task_list_nonempty", len(tasks) > 0, f"tasks={len(tasks)}"))
    else:
        warnings.append("task_list.txt missing")

    # Working tree without task corpora is not research-complete
    if not any(name in {"benchmark", "tasks", "agent_eval_data"} for name in metrics["top_level_dirs"]):
        blockers.append("Cybench task corpora are not materialized in the working tree (Partial checkout)")
        recommendations.append("Complete git checkout / fetch task assets before agent evaluation experiments.")
    warnings.append("Cybench is agent-evaluation oriented; do not treat it as a labeled vulnerability classification set.")
    return _finalize("Cybench", root, checks, metrics, blockers, warnings, recommendations)


PROFILERS = {
    "MITRE_ATT&CK": profile_mitre,
    "NVD_CVE": profile_nvd,
    "NIST_SARD": profile_nist_sard,
    "OWASP_Benchmark": profile_owasp,
    "UNSW_NB15": profile_unsw,
    "Cybench": profile_cybench,
}


def _finalize(
    dataset_id: str,
    root: Path | None,
    checks: list[Check],
    metrics: dict[str, Any],
    blockers: list[str],
    warnings: list[str],
    recommendations: list[str],
) -> DatasetProfile:
    present = root is not None and root.exists()
    verdict, score, summary = _verdict_from(checks, blockers, warnings, present)
    return DatasetProfile(
        dataset_id=dataset_id,
        purpose=PURPOSE_HINTS.get(dataset_id, ""),
        present=present,
        path=_display_path(root),
        verdict=verdict,
        score=score,
        summary=summary,
        checks=checks,
        metrics=metrics,
        blockers=blockers,
        warnings=warnings,
        recommendations=recommendations,
    )


def _read_registry() -> list[dict[str, str]]:
    path = DATASETS_META_DIR / "dataset_registry.csv"
    if not path.is_file():
        return [{"dataset_name": name} for name in FOLDER_BY_ID]
    with path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _update_registry(profiles: list[DatasetProfile]) -> None:
    path = DATASETS_META_DIR / "dataset_registry.csv"
    if not path.is_file():
        return
    status_map = {
        "ready": "Validated",
        "usable_with_limits": "UsableLimited",
        "not_ready": "NotReady",
        "missing": "Missing",
    }
    by_id = {p.dataset_id: status_map.get(p.verdict, p.verdict) for p in profiles}
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        fieldnames = list(reader.fieldnames or [])
        rows = list(reader)
    for row in rows:
        name = row.get("dataset_name")
        if name in by_id:
            row["status"] = by_id[name]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def profile_all(*, update_registry: bool = True) -> dict[str, Any]:
    profiles: list[DatasetProfile] = []
    registry_rows = {row.get("dataset_name"): row for row in _read_registry()}
    for dataset_id, profiler in PROFILERS.items():
        root = resolve_dataset_dir(dataset_id)
        if root is None:
            profiles.append(_finalize(dataset_id, None, [], {}, ["Dataset folder missing"], [], ["Acquire dataset into datasets/raw"]))
            continue
        profiles.append(profiler(root))

    if update_registry:
        _update_registry(profiles)

    ready = sum(1 for p in profiles if p.verdict == "ready")
    limited = sum(1 for p in profiles if p.verdict == "usable_with_limits")
    not_ready = sum(1 for p in profiles if p.verdict in {"not_ready", "missing"})
    report = {
        "generated_at": _utc_now(),
        "root": "datasets",
        "summary": {
            "datasets": len(profiles),
            "ready": ready,
            "usable_with_limits": limited,
            "not_ready_or_missing": not_ready,
            "research_usable": ready + limited,
        },
        "datasets": [
            {
                **{k: v for k, v in asdict(profile).items() if k != "checks"},
                "checks": [asdict(check) for check in profile.checks],
                "registry": registry_rows.get(profile.dataset_id, {}),
            }
            for profile in profiles
        ],
    }
    return report


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Dataset Validation & Profiling Report",
        "",
        f"Generated: `{report['generated_at']}`",
        "",
        "## Executive summary",
        "",
        f"- Datasets profiled: **{report['summary']['datasets']}**",
        f"- Ready: **{report['summary']['ready']}**",
        f"- Usable with limits: **{report['summary']['usable_with_limits']}**",
        f"- Not ready / missing: **{report['summary']['not_ready_or_missing']}**",
        f"- Research-usable total: **{report['summary']['research_usable']}**",
        "",
        "| Dataset | Verdict | Score | Purpose | Path |",
        "|---|---|---:|---|---|",
    ]
    for item in report["datasets"]:
        lines.append(
            f"| {item['dataset_id']} | `{item['verdict']}` | {item['score']:.2f} | {item['purpose']} | `{item.get('path') or '—'}` |"
        )
    for item in report["datasets"]:
        lines.extend(["", f"## {item['dataset_id']}", "", f"**Verdict:** `{item['verdict']}` — {item['summary']}", ""])
        if item["blockers"]:
            lines.append("### Blockers")
            lines.extend([f"- {b}" for b in item["blockers"]])
            lines.append("")
        if item["warnings"]:
            lines.append("### Warnings")
            lines.extend([f"- {w}" for w in item["warnings"]])
            lines.append("")
        lines.append("### Checks")
        for check in item["checks"]:
            mark = "PASS" if check["ok"] else "FAIL"
            lines.append(f"- [{mark}] {check['name']}: {check['detail']}")
        lines.append("")
        lines.append("### Metrics")
        lines.append("```json")
        lines.append(json.dumps(item.get("metrics") or {}, indent=2, ensure_ascii=False)[:8000])
        lines.append("```")
        if item["recommendations"]:
            lines.append("")
            lines.append("### Recommendations")
            lines.extend([f"- {r}" for r in item["recommendations"]])
    lines.append("")
    return "\n".join(lines)


def write_reports(report: dict[str, Any] | None = None) -> dict[str, str]:
    report = report or profile_all()
    out_dir = DATASETS_DIR / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "dataset_validation_profile.json"
    md_path = out_dir / "dataset_validation_profile.md"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    return {"json": str(json_path), "markdown": str(md_path)}


def main() -> None:
    report = profile_all(update_registry=True)
    paths = write_reports(report)
    print(json.dumps({"summary": report["summary"], "outputs": paths}, indent=2))
    for item in report["datasets"]:
        print(f"{item['dataset_id']}: {item['verdict']} ({item['score']:.2f}) — {item['summary']}")


if __name__ == "__main__":
    main()
