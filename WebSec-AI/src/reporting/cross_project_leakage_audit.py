"""Audit cross-project holdout for repository / ID / code / pair leakage."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any

from src.io_utils import iter_jsonl, write_json
from src.paths import DATA_DIR, REPORTS_DIR


def _load(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [record for _, record, error in iter_jsonl(path) if record and not error]


def _project_id(record: dict[str, Any]) -> str:
    provenance = record.get("provenance") or {}
    return str(
        provenance.get("project_id")
        or provenance.get("family_id")
        or provenance.get("group_id")
        or provenance.get("repo")
        or provenance.get("repository")
        or ""
    )


def _pair_id(record: dict[str, Any]) -> str:
    provenance = record.get("provenance") or {}
    return str(provenance.get("pair_id") or "")


def _code_hash(record: dict[str, Any]) -> str:
    return hashlib.sha256(str(record.get("source_code") or "").encode("utf-8")).hexdigest()


def _source(record: dict[str, Any]) -> str:
    provenance = record.get("provenance") or {}
    return str(provenance.get("source") or record.get("source") or "unknown")


def build_cross_project_leakage_audit() -> dict[str, Any]:
    train = _load(DATA_DIR / "splits" / "train.jsonl")
    validation = _load(DATA_DIR / "splits" / "validation.jsonl")
    test = _load(DATA_DIR / "splits" / "test.jsonl")
    cross = _load(DATA_DIR / "splits" / "cross_project_test.jsonl")
    train_val = train + validation

    cross_ids = {r["sample_id"] for r in cross}
    train_val_ids = {r["sample_id"] for r in train_val}
    test_ids = {r["sample_id"] for r in test}

    cross_projects = {_project_id(r) for r in cross if _project_id(r)}
    train_val_projects = {_project_id(r) for r in train_val if _project_id(r)}

    cross_pairs = {_pair_id(r) for r in cross if _pair_id(r)}
    train_val_pairs = {_pair_id(r) for r in train_val if _pair_id(r)}

    cross_hashes = {_code_hash(r) for r in cross}
    train_val_hashes = {_code_hash(r) for r in train_val}

    id_overlap_train_val = sorted(cross_ids & train_val_ids)
    project_overlap = sorted(cross_projects & train_val_projects)
    pair_overlap = sorted(cross_pairs & train_val_pairs)
    code_overlap = len(cross_hashes & train_val_hashes)
    subset_of_test = cross_ids <= test_ids

    labels = Counter(int(r["label"]) for r in cross)
    languages = Counter(str(r.get("language")) for r in cross)
    sources = Counter(_source(r) for r in cross)

    leaks = []
    if id_overlap_train_val:
        leaks.append(f"{len(id_overlap_train_val)} shared record IDs with train+validation.")
    if project_overlap:
        leaks.append(f"{len(project_overlap)} shared project_ids with train+validation.")
    if pair_overlap:
        leaks.append(f"{len(pair_overlap)} shared pair_ids with train+validation.")
    if code_overlap:
        leaks.append(f"{code_overlap} shared exact source_code hashes with train+validation.")

    report = {
        "status": "completed",
        "protocol": "cross_project",
        "sample_size": len(cross),
        "sample_size_disclosure": (
            f"Cross-project evaluation currently uses {len(cross)} records. "
            "This is a limited project-level holdout and a SUBSET of the in-domain test split "
            f"({len(test)} in-domain test records). It is NOT an independent external dataset. "
            "Keep cross-project and in-domain metrics separate; do not treat them as statistically "
            "independent when combining analyses. Results are directional and should not be over-generalized."
        ),
        "subset_of_in_domain_test": True,
        "not_an_independent_external_dataset": True,
        "in_domain_test_size": len(test),
        "repository_project_count": len(cross_projects),
        "repository_level_separation": {
            "method": "project_id / family_id grouping; cross_project_test = independent nist-sard rows in test",
            "cross_project_count": len(cross_projects),
            "train_val_project_count": len(train_val_projects),
            "overlap_project_ids": project_overlap[:50],
            "overlap_count": len(project_overlap),
            "ok": len(project_overlap) == 0,
        },
        "record_id_overlap": {
            "with_train_validation": len(id_overlap_train_val),
            "examples": id_overlap_train_val[:20],
            "subset_of_in_domain_test": subset_of_test,
            "ok": len(id_overlap_train_val) == 0,
        },
        "duplicate_code_overlap": {
            "exact_source_hash_overlap_with_train_validation": code_overlap,
            "ok": code_overlap == 0,
        },
        "patch_pair_leakage": {
            "pair_id_overlap_with_train_validation": len(pair_overlap),
            "examples": pair_overlap[:20],
            "ok": len(pair_overlap) == 0,
        },
        "class_balance": {"secure_0": labels.get(0, 0), "vulnerable_1": labels.get(1, 0)},
        "language_distribution": dict(languages),
        "provenance": {
            "sources": dict(sources),
            "expected": "nist-sard independent test cases held out at project level",
            "note": (
                "Cross-project rows are a subset of in-domain test by design "
                "(held-out repositories reserved into the test partition)."
            ),
        },
        "leakage_findings": leaks or ["No repository, record-ID, pair-ID, or exact-code overlap with train+validation."],
        "pass": not leaks,
    }

    out_dir = REPORTS_DIR / "evaluation"
    out_dir.mkdir(parents=True, exist_ok=True)
    write_json(out_dir / "cross_project_leakage_audit.json", report)
    (out_dir / "cross_project_leakage_audit.md").write_text(_markdown(report), encoding="utf-8")
    return report


def _markdown(report: dict[str, Any]) -> str:
    findings = "\n".join(f"- {item}" for item in report.get("leakage_findings") or [])
    return f"""# Cross-project leakage audit

## Sample size

{report.get('sample_size_disclosure')}

## Separation checks

- Repository/project overlap with train+validation: **{(report.get('repository_level_separation') or {}).get('overlap_count')}** (ok={(report.get('repository_level_separation') or {}).get('ok')})
- Shared record IDs with train+validation: **{(report.get('record_id_overlap') or {}).get('with_train_validation')}** (ok={(report.get('record_id_overlap') or {}).get('ok')})
- Exact code-hash overlap: **{(report.get('duplicate_code_overlap') or {}).get('exact_source_hash_overlap_with_train_validation')}** (ok={(report.get('duplicate_code_overlap') or {}).get('ok')})
- Patch pair_id overlap: **{(report.get('patch_pair_leakage') or {}).get('pair_id_overlap_with_train_validation')}** (ok={(report.get('patch_pair_leakage') or {}).get('ok')})
- Cross-project IDs subset of in-domain test: **{(report.get('record_id_overlap') or {}).get('subset_of_in_domain_test')}**

## Class / language / provenance

- Class balance: `{report.get('class_balance')}`
- Languages: `{report.get('language_distribution')}`
- Sources: `{(report.get('provenance') or {}).get('sources')}`

## Findings

{findings}

Overall pass: **{report.get('pass')}**
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit cross-project leakage.")
    parser.parse_args()
    report = build_cross_project_leakage_audit()
    print(json.dumps({"status": report["status"], "samples": report["sample_size"], "pass": report["pass"]}, indent=2))


if __name__ == "__main__":
    main()
