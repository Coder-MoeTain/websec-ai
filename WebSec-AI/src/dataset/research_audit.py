"""Full research-dataset audit: structure, duplicates, SHA-256, leakage, Cybench, report."""

from __future__ import annotations

import csv
import hashlib
import json
import os
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from src.dataset.research_profile import (
    FOLDER_BY_ID,
    profile_all,
    resolve_dataset_dir,
    write_reports as write_profile_reports,
)
from src.paths import DATASETS_DIR, DATASETS_RAW_DIR, ROOT

SKIP_DIR_NAMES = {".git", "__pycache__", ".venv", "node_modules", ".github"}
HASH_MAX_BYTES = 64 * 1024 * 1024  # skip hashing individual files larger than 64MB in duplicate/manifest sample modes
MANIFEST_SKIP_SUFFIXES = {".pack", ".idx", ".rev", ".promisor"}  # git internals if walked


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _rel(path: Path) -> str:
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return str(path).replace("\\", "/")


def _iter_files(root: Path) -> Iterable[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in SKIP_DIR_NAMES]
        for name in filenames:
            yield Path(dirpath) / name


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def structural_validation() -> dict[str, Any]:
    """Reuse dataset profiler as structural validation."""
    report = profile_all(update_registry=True)
    write_profile_reports(report)
    return {
        "section": "structural_validation",
        "summary": report["summary"],
        "datasets": [
            {
                "dataset_id": item["dataset_id"],
                "verdict": item["verdict"],
                "score": item["score"],
                "present": item["present"],
                "path": item.get("path"),
                "blockers": item.get("blockers") or [],
                "warnings": item.get("warnings") or [],
                "checks_passed": sum(1 for c in item.get("checks") or [] if c.get("ok")),
                "checks_total": len(item.get("checks") or []),
            }
            for item in report["datasets"]
        ],
        "profile_report": "datasets/reports/dataset_validation_profile.md",
    }


def build_sha256_manifest(*, max_file_bytes: int | None = None) -> dict[str, Any]:
    """Write per-file SHA-256 manifest for all research datasets (excluding .git)."""
    out_dir = DATASETS_DIR / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = out_dir / "integrity_manifest.jsonl"
    summary_path = out_dir / "integrity_manifest_summary.json"

    records: list[dict[str, Any]] = []
    skipped_large = 0
    errors = 0
    by_dataset: dict[str, dict[str, int]] = {}

    with manifest_path.open("w", encoding="utf-8") as handle:
        for dataset_id, folder in FOLDER_BY_ID.items():
            root = resolve_dataset_dir(dataset_id)
            stats = {"files": 0, "hashed": 0, "skipped_large": 0, "errors": 0, "bytes": 0}
            by_dataset[dataset_id] = stats
            if root is None:
                continue
            for path in _iter_files(root):
                if path.suffix.lower() in MANIFEST_SKIP_SUFFIXES and ".git" in path.parts:
                    continue
                stats["files"] += 1
                try:
                    size = path.stat().st_size
                except OSError:
                    stats["errors"] += 1
                    errors += 1
                    continue
                stats["bytes"] += size
                if max_file_bytes is not None and size > max_file_bytes:
                    stats["skipped_large"] += 1
                    skipped_large += 1
                    row = {
                        "dataset_id": dataset_id,
                        "path": _rel(path),
                        "bytes": size,
                        "sha256": None,
                        "skipped": "too_large",
                    }
                    handle.write(json.dumps(row) + "\n")
                    records.append(row)
                    continue
                try:
                    digest = _sha256_file(path)
                    stats["hashed"] += 1
                    row = {
                        "dataset_id": dataset_id,
                        "path": _rel(path),
                        "bytes": size,
                        "sha256": digest,
                        "skipped": None,
                    }
                    handle.write(json.dumps(row) + "\n")
                    records.append(row)
                except OSError:
                    stats["errors"] += 1
                    errors += 1

    summary = {
        "generated_at": _utc_now(),
        "manifest": _rel(manifest_path),
        "files_total": sum(s["files"] for s in by_dataset.values()),
        "hashed": sum(s["hashed"] for s in by_dataset.values()),
        "skipped_large": skipped_large,
        "errors": errors,
        "by_dataset": by_dataset,
    }
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return {
        "section": "sha256_integrity_manifest",
        "summary": summary,
        "manifest_path": _rel(manifest_path),
        "summary_path": _rel(summary_path),
        # Keep memory light in the parent report: do not embed all rows.
        "sample": records[:20],
    }


def duplicate_file_detection(manifest_summary: dict[str, Any] | None = None) -> dict[str, Any]:
    """Detect duplicate file contents using the integrity manifest when available."""
    manifest_path = DATASETS_DIR / "reports" / "integrity_manifest.jsonl"
    hash_map: dict[str, list[dict[str, Any]]] = defaultdict(list)
    hashed = 0
    if not manifest_path.is_file():
        return {
            "section": "duplicate_file_detection",
            "error": "integrity_manifest.jsonl missing; run SHA-256 manifest first",
            "duplicate_groups": 0,
            "groups": [],
        }

    with manifest_path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            row = json.loads(line)
            digest = row.get("sha256")
            if not digest:
                continue
            hashed += 1
            hash_map[digest].append(
                {
                    "dataset_id": row.get("dataset_id"),
                    "path": row.get("path"),
                    "bytes": row.get("bytes"),
                }
            )

    groups = []
    cross_dataset = 0
    within_dataset = 0
    for digest, items in hash_map.items():
        if len(items) < 2:
            continue
        datasets = {item["dataset_id"] for item in items}
        kind = "cross_dataset" if len(datasets) > 1 else "within_dataset"
        if kind == "cross_dataset":
            cross_dataset += 1
        else:
            within_dataset += 1
        groups.append(
            {
                "sha256": digest,
                "count": len(items),
                "kind": kind,
                "bytes": items[0].get("bytes"),
                "files": items[:30],
            }
        )

    groups.sort(key=lambda g: (-g["count"], g["sha256"]))
    return {
        "section": "duplicate_file_detection",
        "files_hashed": hashed,
        "duplicate_groups": len(groups),
        "within_dataset_groups": within_dataset,
        "cross_dataset_groups": cross_dataset,
        "groups": groups[:200],
        "note": "Exact content duplicates by SHA-256. Large skipped files are excluded.",
    }


def train_test_leakage_audit() -> dict[str, Any]:
    """Audit train/test leakage for datasets that expose supervised partitions."""
    findings: list[dict[str, Any]] = []

    # UNSW-NB15: id overlap + feature-row hash overlap (excluding id)
    unsw = resolve_dataset_dir("UNSW_NB15")
    if unsw is not None:
        train = unsw / "UNSW_NB15_training-set.csv"
        test = unsw / "UNSW_NB15_testing-set.csv"
        if train.is_file() and test.is_file():
            def load_split(path: Path) -> tuple[set[str], set[str], int]:
                ids: set[str] = set()
                row_hashes: set[str] = set()
                count = 0
                with path.open("r", encoding="utf-8-sig", newline="") as handle:
                    reader = csv.DictReader(handle)
                    fields = [f for f in (reader.fieldnames or []) if f and f.lower() != "id"]
                    for row in reader:
                        count += 1
                        rid = str(row.get("id", "")).strip()
                        if rid:
                            ids.add(rid)
                        payload = "\x1f".join(str(row.get(f, "")) for f in fields)
                        row_hashes.add(hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest())
                return ids, row_hashes, count

            train_ids, train_rows, train_n = load_split(train)
            test_ids, test_rows, test_n = load_split(test)
            id_overlap = train_ids & test_ids
            row_overlap = train_rows & test_rows
            # In the published CSV partition, `id` restarts at 1 in each file, so id
            # overlap is expected and is NOT train/test leakage by itself.
            overlap_rate = len(row_overlap) / max(1, test_n)
            findings.append(
                {
                    "dataset_id": "UNSW_NB15",
                    "ok": overlap_rate < 0.05,
                    "train_rows": train_n,
                    "test_rows": test_n,
                    "id_overlap": len(id_overlap),
                    "id_overlap_informative_only": True,
                    "feature_row_overlap": len(row_overlap),
                    "feature_row_overlap_rate_vs_test": round(overlap_rate, 6),
                    "sample_overlapping_ids": sorted(list(id_overlap))[:20],
                    "detail": (
                        "Feature-row SHA-256 overlap is the leakage signal; "
                        "id values restart per CSV and are informational only. "
                        f"feature_overlap_rate={overlap_rate:.4%} of test rows."
                    ),
                    "warning": (
                        f"{len(row_overlap)} identical feature rows appear in both splits "
                        f"({overlap_rate:.2%} of test)."
                        if row_overlap
                        else None
                    ),
                }
            )
        else:
            findings.append(
                {
                    "dataset_id": "UNSW_NB15",
                    "ok": False,
                    "detail": "Training/testing CSV missing; leakage audit skipped.",
                }
            )
    else:
        findings.append({"dataset_id": "UNSW_NB15", "ok": False, "detail": "Dataset missing."})

    # OWASP: no train/test split in-repo; note expectedresults uniqueness instead
    owasp = resolve_dataset_dir("OWASP_Benchmark")
    if owasp is not None:
        expected = owasp / "expectedresults-1.2.csv"
        if expected.is_file():
            keys: set[str] = set()
            dup = 0
            total = 0
            with expected.open("r", encoding="utf-8", newline="") as handle:
                reader = csv.DictReader(handle)
                for row in reader:
                    total += 1
                    key = str(row.get("test name") or row.get("# test name") or row.get(next(iter(row))) or "")
                    digest = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
                    if digest in keys:
                        dup += 1
                    keys.add(digest)
            findings.append(
                {
                    "dataset_id": "OWASP_Benchmark",
                    "ok": dup == 0,
                    "label_rows": total,
                    "duplicate_label_rows": dup,
                    "detail": "No train/test split published in-repo; audited expectedresults row uniqueness.",
                }
            )

    # Juliet / MITRE / NVD / Cybench: no standard train/test partition in raw acquisition
    for dataset_id in ("NIST_SARD", "MITRE_ATT&CK", "NVD_CVE", "Cybench"):
        findings.append(
            {
                "dataset_id": dataset_id,
                "ok": True,
                "detail": "No supervised train/test partition in the acquired raw layout; leakage N/A.",
                "na": True,
            }
        )

    failed = [f for f in findings if not f.get("ok") and not f.get("na")]
    return {
        "section": "train_test_leakage_audit",
        "ok": len(failed) == 0,
        "failed_datasets": [f["dataset_id"] for f in failed],
        "findings": findings,
    }


def cybench_task_corpus_validation() -> dict[str, Any]:
    root = resolve_dataset_dir("Cybench")
    if root is None:
        return {
            "section": "cybench_task_corpus_validation",
            "ok": False,
            "present": False,
            "detail": "Cybench folder missing.",
        }

    task_list = root / "task_list.txt"
    subtask_list = root / "subtask_list.txt"
    listed: list[str] = []
    if task_list.is_file():
        listed = [line.strip() for line in task_list.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]

    present = []
    missing = []
    for rel in listed:
        # Task paths may contain brackets/spaces
        path = root / rel
        if path.exists():
            present.append(rel)
        else:
            missing.append(rel)

    benchmark_dir = root / "benchmark"
    top_dirs = sorted(
        p.name for p in root.iterdir() if p.is_dir() and p.name not in SKIP_DIR_NAMES and not p.name.startswith(".")
    )
    return {
        "section": "cybench_task_corpus_validation",
        "ok": len(listed) > 0 and len(missing) == 0 and benchmark_dir.is_dir(),
        "present": True,
        "path": _rel(root),
        "task_list_count": len(listed),
        "tasks_on_disk": len(present),
        "tasks_missing": len(missing),
        "missing_sample": missing[:40],
        "present_sample": present[:20],
        "top_level_dirs": top_dirs,
        "benchmark_dir_exists": benchmark_dir.is_dir(),
        "subtask_list_exists": subtask_list.is_file(),
        "harness_files": sorted(p.name for p in root.iterdir() if p.is_file())[:30],
        "detail": (
            "Task corpora fully materialized."
            if len(listed) > 0 and len(missing) == 0 and benchmark_dir.is_dir()
            else "Partial checkout: task_list references paths that are not on disk."
        ),
        "recommendation": (
            None
            if len(missing) == 0 and benchmark_dir.is_dir()
            else "Complete Cybench checkout so `benchmark/` task directories exist for each task_list entry."
        ),
    }


def render_markdown(report: dict[str, Any]) -> str:
    s = report.get("structural_validation", {}).get("summary", {})
    d = report.get("duplicate_file_detection", {})
    m = report.get("sha256_integrity_manifest", {}).get("summary", {})
    l = report.get("train_test_leakage_audit", {})
    c = report.get("cybench_task_corpus_validation", {})
    lines = [
        "# Research Dataset Audit Report",
        "",
        f"Generated: `{report.get('generated_at')}`",
        "",
        "## Overview",
        "",
        f"- Structural ready: **{s.get('ready', '—')}** / usable-limited: **{s.get('usable_with_limits', '—')}** / not ready: **{s.get('not_ready_or_missing', '—')}**",
        f"- SHA-256 hashed files: **{m.get('hashed', '—')}** (skipped large: {m.get('skipped_large', 0)}, errors: {m.get('errors', 0)})",
        f"- Duplicate groups: **{d.get('duplicate_groups', '—')}** (within: {d.get('within_dataset_groups', '—')}, cross: {d.get('cross_dataset_groups', '—')})",
        f"- Train/test leakage audit OK: **{l.get('ok', '—')}**",
        f"- Cybench corpus OK: **{c.get('ok', '—')}** — missing tasks: **{c.get('tasks_missing', '—')}** / listed: **{c.get('task_list_count', '—')}**",
        "",
        "## 1. Dataset structural validation",
        "",
        "| Dataset | Verdict | Score | Checks | Blockers |",
        "|---|---|---:|---:|---|",
    ]
    for item in report.get("structural_validation", {}).get("datasets", []):
        blockers = "; ".join(item.get("blockers") or []) or "—"
        lines.append(
            f"| {item['dataset_id']} | `{item['verdict']}` | {item['score']:.2f} | {item['checks_passed']}/{item['checks_total']} | {blockers} |"
        )

    lines.extend(
        [
            "",
            "## 2. Duplicate file detection",
            "",
            f"- Files hashed: {d.get('files_hashed')}",
            f"- Duplicate groups: {d.get('duplicate_groups')}",
            f"- Within-dataset groups: {d.get('within_dataset_groups')}",
            f"- Cross-dataset groups: {d.get('cross_dataset_groups')}",
            "",
        ]
    )
    for group in (d.get("groups") or [])[:15]:
        lines.append(f"- `{group['sha256'][:12]}…` × {group['count']} ({group['kind']})")
        for f in group.get("files", [])[:5]:
            lines.append(f"  - `{f.get('dataset_id')}` `{f.get('path')}`")

    lines.extend(
        [
            "",
            "## 3. SHA-256 integrity manifest",
            "",
            f"- Manifest: `{report.get('sha256_integrity_manifest', {}).get('manifest_path')}`",
            f"- Summary: `{report.get('sha256_integrity_manifest', {}).get('summary_path')}`",
            f"- Hashed: {m.get('hashed')} / total files scanned: {m.get('files_total')}",
            "",
            "## 4. Train/Test leakage audit",
            "",
        ]
    )
    for finding in l.get("findings", []):
        flag = "PASS" if finding.get("ok") else "FAIL"
        na = " (N/A)" if finding.get("na") else ""
        lines.append(f"- [{flag}]{na} **{finding['dataset_id']}**: {finding.get('detail', '')}")
        if finding.get("id_overlap") is not None:
            lines.append(
                f"  - train={finding.get('train_rows')} test={finding.get('test_rows')} "
                f"id_overlap={finding.get('id_overlap')} "
                f"(informative_only={finding.get('id_overlap_informative_only', False)}) "
                f"feature_row_overlap={finding.get('feature_row_overlap')} "
                f"rate={finding.get('feature_row_overlap_rate_vs_test', '—')}"
            )
        if finding.get("warning"):
            lines.append(f"  - warning: {finding['warning']}")

    lines.extend(
        [
            "",
            "## 5. Cybench task corpus validation",
            "",
            f"- OK: **{c.get('ok')}**",
            f"- Task list entries: {c.get('task_list_count')}",
            f"- On disk: {c.get('tasks_on_disk')}",
            f"- Missing: {c.get('tasks_missing')}",
            f"- `benchmark/` exists: {c.get('benchmark_dir_exists')}",
            f"- Detail: {c.get('detail')}",
            "",
        ]
    )
    if c.get("missing_sample"):
        lines.append("Missing sample:")
        for rel in c["missing_sample"][:25]:
            lines.append(f"- `{rel}`")
    if c.get("recommendation"):
        lines.extend(["", f"**Recommendation:** {c['recommendation']}"])

    lines.extend(["", "## 6. Overall research readiness", ""])
    overall = report.get("overall", {})
    lines.append(f"- Verdict: **`{overall.get('verdict')}`**")
    lines.append(f"- {overall.get('summary')}")
    for item in overall.get("blockers", []):
        lines.append(f"- Blocker: {item}")
    for item in overall.get("limits", []):
        lines.append(f"- Limit: {item}")
    lines.append("")
    return "\n".join(lines)


def _overall(report: dict[str, Any]) -> dict[str, Any]:
    blockers: list[str] = []
    soft: list[str] = []
    structural = report.get("structural_validation", {})
    for item in structural.get("datasets", []):
        if item.get("verdict") in {"not_ready", "missing"}:
            if item.get("dataset_id") == "Cybench":
                soft.append(f"Cybench: {item.get('verdict')}")
            else:
                blockers.append(f"{item['dataset_id']}: {item.get('verdict')}")
    leakage = report.get("train_test_leakage_audit", {})
    if not leakage.get("ok", True):
        blockers.append(f"Train/test leakage failed: {', '.join(leakage.get('failed_datasets') or [])}")
    else:
        for finding in leakage.get("findings") or []:
            if finding.get("warning"):
                soft.append(f"{finding['dataset_id']}: {finding['warning']}")
    cybench = report.get("cybench_task_corpus_validation", {})
    if not cybench.get("ok", False):
        soft.append(
            f"Cybench corpus incomplete ({cybench.get('tasks_missing', '?')} missing of {cybench.get('task_list_count', '?')})"
        )
    if blockers:
        verdict = "not_ready"
        summary = "One or more critical audit gates failed."
    elif soft:
        verdict = "usable_with_limits"
        summary = "Core datasets are research-usable; remaining limits are documented below."
    else:
        verdict = "ready"
        summary = "All audited datasets passed structural, integrity, leakage, and Cybench corpus checks."
    return {"verdict": verdict, "summary": summary, "blockers": blockers, "limits": soft}


def run_full_audit(*, hash_max_file_bytes: int | None = HASH_MAX_BYTES) -> dict[str, Any]:
    structural = structural_validation()
    manifest = build_sha256_manifest(max_file_bytes=hash_max_file_bytes)
    duplicates = duplicate_file_detection()
    leakage = train_test_leakage_audit()
    cybench = cybench_task_corpus_validation()

    report: dict[str, Any] = {
        "generated_at": _utc_now(),
        "root": _rel(DATASETS_RAW_DIR),
        "structural_validation": structural,
        "duplicate_file_detection": duplicates,
        "sha256_integrity_manifest": manifest,
        "train_test_leakage_audit": leakage,
        "cybench_task_corpus_validation": cybench,
    }
    report["overall"] = _overall(report)

    out_dir = DATASETS_DIR / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "dataset_full_audit.json"
    md_path = out_dir / "dataset_full_audit.md"
    # Slim JSON for dashboard: drop huge duplicate file lists beyond first 200 already capped
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    report["outputs"] = {"json": _rel(json_path), "markdown": _rel(md_path)}
    return report


def main() -> None:
    report = run_full_audit()
    print(json.dumps({"overall": report["overall"], "outputs": report["outputs"]}, indent=2))
    print("Structural:", report["structural_validation"]["summary"])
    print("Duplicates:", report["duplicate_file_detection"]["duplicate_groups"])
    print("Manifest hashed:", report["sha256_integrity_manifest"]["summary"]["hashed"])
    print("Leakage OK:", report["train_test_leakage_audit"]["ok"])
    print("Cybench OK:", report["cybench_task_corpus_validation"]["ok"],
          "missing", report["cybench_task_corpus_validation"]["tasks_missing"])


if __name__ == "__main__":
    main()
