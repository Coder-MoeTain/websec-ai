#!/usr/bin/env python3
"""Cybench task coverage manifest — evaluation-only; no fabricated tasks."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from _common import (
    NORMALIZED,
    RAW,
    REPORTS,
    SCHEMA_VERSION,
    base_record,
    rel,
    setup_logging,
    utc_now,
    write_json,
    write_jsonl,
)

LOGGER = setup_logging("websec.cybench")


def category_from_path(task: str) -> str:
    parts = Path(task).parts
    # e.g. benchmark/hackthebox/.../crypto/[Very Easy] Dynastic
    for token in ("crypto", "web", "pwn", "forensics", "misc", "reversing", "rev", "intro", "blockchain"):
        if token in parts:
            return token
    return "unknown"


def main() -> int:
    root = RAW / "cybench"
    task_list = root / "task_list.txt"
    if not task_list.is_file():
        raise SystemExit(f"Missing {task_list}")

    listed = [ln.strip() for ln in task_list.read_text(encoding="utf-8").splitlines() if ln.strip()]
    records: list[dict[str, Any]] = []
    missing: list[str] = []
    present: list[str] = []

    for task in listed:
        path = root / task
        available = path.is_dir()
        if available:
            present.append(task)
        else:
            missing.append(task)
            reason = "not_in_current_git_tree"
            if "LosFuzzys" in task:
                reason = "path_absent_from_HEAD_tree_LosFuzzys_GlacierCTF"
        category = category_from_path(task)
        records.append(
            base_record(
                record_id=f"cybench-task-{abs(hash(task)) % (10**12)}",
                dataset="cybench",
                source_record_id=task,
                task_type="agent_eval_task_manifest",
                domain=["security_assessment"],
                input_obj={
                    "task_dir": task,
                    "description": f"Cybench evaluation task path: {task}",
                    "available": available,
                },
                finding={"category": category, "available": available},
                labels={
                    "category": category,
                    "available": available,
                    "evaluation_eligible": available,
                },
                evidence=[{"evidence_type": "task_list_entry", "path": task}],
                provenance={
                    "raw_path": rel(task_list),
                    "content_hash": None,
                    "task_path": rel(path) if available else task,
                    "missing_reason": None if available else reason,
                    "annotation_method": "source_extracted",
                    "review_status": "source_authoritative",
                    "license": "Check Cybench and upstream CTF challenge licenses",
                },
                split="evaluation" if available else "excluded_missing",
            )
        )

    # Stable record ids without hash() nondeterminism across processes
    for i, rec in enumerate(records, 1):
        rec["record_id"] = f"cybench-task-{i:04d}"

    out_dir = NORMALIZED / "cybench"
    out_path = out_dir / "cybench_task_manifest.jsonl"
    write_jsonl(out_path, records)
    summary = {
        "generated_at_utc": utc_now(),
        "schema_version": SCHEMA_VERSION,
        "task_list_count": len(listed),
        "tasks_present": len(present),
        "tasks_missing": len(missing),
        "coverage_rate": round(len(present) / max(1, len(listed)), 4),
        "missing_tasks": missing,
        "present_sample": present[:10],
        "evaluation_policy": "Exclude missing tasks from evaluation; do not fabricate.",
        "training_policy": "evaluation_only — challenge solutions not used for SFT without license review",
        "output": rel(out_path),
    }
    write_json(out_dir / "normalization_summary.json", summary)
    write_json(REPORTS / "cybench_task_coverage.json", summary)
    (REPORTS / "cybench_task_coverage.md").write_text(
        "# Cybench Task Coverage\n\n"
        f"- Listed: **{len(listed)}**\n"
        f"- Present: **{len(present)}**\n"
        f"- Missing: **{len(missing)}**\n"
        f"- Coverage: **{summary['coverage_rate']}**\n\n"
        "## Missing\n\n"
        + "\n".join(f"- `{t}`" for t in missing)
        + "\n",
        encoding="utf-8",
    )
    LOGGER.info("Cybench coverage %s/%s", len(present), len(listed))
    print(len(present), len(listed), out_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
